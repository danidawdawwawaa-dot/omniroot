#!/usr/bin/env python3
"""store.py - Magisk module ecosystem: repositories, install, updates, safety.

Covers what the Magisk/KernelSU/APatch ecosystem actually uses:

  * repositories  - an index of modules (Magisk-Modules-Alt-Repo style
                    `modules.json`, plus any custom index URL)
  * install       - download a module zip, verify size/sha256, validate the
                    archive before it ever reaches /data/adb
  * updates       - version compare against installed modules
  * safety        - boot-loop counting and automatic module quarantine, which is
                    Magisk's `magisk --bootloop-protect` equivalent

No third-party dependencies: urllib, hashlib, zipfile, json.
"""

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile

MAX_ZIP_BYTES = 256 * 1024 * 1024  # refuse absurd modules
MAX_UNCOMPRESSED = 1024 * 1024 * 1024  # zip-bomb guard
USER_AGENT = "omnirootd/0.1 (+https://github.com/omniroot)"


# --------------------------------------------------------------------- repos


class Repo:
    """A module index. `url` may be http(s) or file://."""

    def __init__(self, name, url, enabled=True):
        self.name = name
        self.url = url
        self.enabled = enabled

    def __repr__(self):
        return "Repo(%r, %r)" % (self.name, self.url)


def _fetch(url, timeout=30, max_bytes=8 * 1024 * 1024):
    if url.startswith("file://"):
        path = urllib.parse.urlparse(url).path
        with open(path, "rb") as f:
            return f.read(max_bytes)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(max_bytes)


def parse_index(payload):
    """Accept several index shapes and normalise to a list of dicts."""
    data = json.loads(payload.decode("utf-8", "replace"))
    entries = data.get("modules") if isinstance(data, dict) else data
    if entries is None:
        raise ValueError("index has no 'modules' array")
    out = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        mid = e.get("id") or e.get("moduleId") or e.get("name")
        if not mid:
            continue
        zip_url = (
            e.get("zipUrl")
            or e.get("zip")
            or e.get("download")
            or e.get("downloadUrl")
            or e.get("zip_url")
        )
        out.append(
            {
                "id": str(mid).strip(),
                "name": e.get("name") or e.get("moduleName") or str(mid),
                "version": str(e.get("version") or e.get("versionName") or "?"),
                "versionCode": _as_int(e.get("versionCode") or e.get("version_code")),
                "author": e.get("author") or e.get("added") or "",
                "description": (e.get("description") or "").strip(),
                "zip": zip_url,
                "sha256": (e.get("sha256") or "").lower() or None,
                "size": _as_int(e.get("size")),
                "homepage": e.get("homepage") or e.get("repo") or "",
                "categories": e.get("categories") or [],
            }
        )
    return out


def _as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def version_key(version, code=0):
    """Sortable key. Magisk modules use dotted strings plus a versionCode int."""
    nums = [int(x) for x in re.findall(r"\d+", str(version))][:4]
    nums += [0] * (4 - len(nums))
    return (code or 0, *nums)


def is_newer(remote_version, remote_code, local_version, local_code):
    return version_key(remote_version, remote_code) > version_key(
        local_version, local_code
    )


# --------------------------------------------------------------- zip safety


class ModuleArchiveError(ValueError):
    pass


def validate_archive(path):
    """Reject anything we would not want to unpack into /data/adb.

    Returns dict(id, name, version, files, uncompressed, has_mount, has_scripts).
    """
    if not os.path.exists(path):
        raise ModuleArchiveError("no such file: %s" % path)
    size = os.path.getsize(path)
    if size > MAX_ZIP_BYTES:
        raise ModuleArchiveError("archive too large: %d bytes" % size)
    if not zipfile.is_zipfile(path):
        raise ModuleArchiveError("not a zip archive")

    total = 0
    names = []
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        if bad is not None:
            raise ModuleArchiveError("corrupt entry: %s" % bad)
        for info in z.infolist():
            n = info.filename
            if n.startswith("/") or ".." in n.split("/"):
                raise ModuleArchiveError("unsafe path: %s" % n)
            if n.startswith("__MACOSX/") or n.endswith(".DS_Store"):
                continue
            total += info.file_size
            if total > MAX_UNCOMPRESSED:
                raise ModuleArchiveError("uncompressed size exceeds 1 GiB (zip bomb?)")
            names.append(n)

        # module.prop may be at the root or one level down
        prop_name = None
        for cand in ("module.prop",) + tuple(
            n + "/module.prop" for n in {x.split("/")[0] for x in names}
        ):
            if cand in names:
                prop_name = cand
                break
        if prop_name is None:
            raise ModuleArchiveError("no module.prop - not a module archive")

        with z.open(prop_name) as f:
            prop_text = f.read(64 * 1024).decode("utf-8", "replace")

    props = {}
    for line in prop_text.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()

    mid = props.get("id", "").strip()
    if not mid:
        raise ModuleArchiveError("module.prop has no id")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", mid):
        raise ModuleArchiveError("invalid module id: %r" % mid)

    return {
        "id": mid,
        "name": props.get("name", mid),
        "version": props.get("version", "?"),
        "versionCode": _as_int(props.get("versionCode")),
        "author": props.get("author", ""),
        "description": props.get("description", ""),
        "files": len(names),
        "uncompressed": total,
        "archive": os.path.basename(path),
        "has_mount": any(
            n.split("/")[0] in ("system", "vendor", "product", "system_ext", "odm")
            for n in names
        ),
        "has_scripts": any(
            n.split("/")[-1] in ("post-fs-data.sh", "service.sh", "boot-completed.sh")
            for n in names
        ),
        "has_kpm": any(n.startswith("kpm/") or n.endswith(".kpm") for n in names),
    }


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url, dest, expect_sha256=None, timeout=120):
    """Download with a hard size cap and optional checksum verification."""
    if url.startswith("file://"):
        src = urllib.parse.urlparse(url).path
        shutil.copyfile(src, dest)
    else:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        written = 0
        with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_ZIP_BYTES:
                    raise ModuleArchiveError(
                        "download exceeds %d bytes" % MAX_ZIP_BYTES
                    )
                f.write(chunk)

    digest = sha256_file(dest)
    if expect_sha256 and digest != expect_sha256.lower():
        os.remove(dest)
        raise ModuleArchiveError(
            "sha256 mismatch: got %s want %s" % (digest[:16], expect_sha256[:16])
        )
    return digest


# --------------------------------------------------------- bootloop protection


class BootGuard:
    """Magisk's bootloop protection, but with the counter in our state dir.

    Each boot increments `boot_count`. The daemon marks a boot *good* once the
    system has been up long enough (or the user confirms). If boot_count reaches
    `limit` without a good marker, every module enabled after the last good boot
    is quarantined so the device boots next time.
    """

    def __init__(self, root, limit=3):
        self.root = root
        self.limit = limit

    @property
    def count_path(self):
        return os.path.join(self.root, "run", "boot_count")

    @property
    def good_path(self):
        return os.path.join(self.root, "run", "last_good_boot")

    def _read_int(self, path):
        try:
            with open(path) as f:
                return int(f.read().strip() or 0)
        except (OSError, ValueError):
            return 0

    def boot(self, now=None):
        os.makedirs(os.path.dirname(self.count_path), exist_ok=True)
        n = self._read_int(self.count_path) + 1
        with open(self.count_path, "w") as f:
            f.write(str(n))
        return {"boot_count": n, "limit": self.limit, "tripped": n >= self.limit}

    def mark_good(self, now=None):
        os.makedirs(os.path.dirname(self.good_path), exist_ok=True)
        ts = int(now if now is not None else time.time())
        with open(self.good_path, "w") as f:
            f.write(str(ts))
        with open(self.count_path, "w") as f:
            f.write("0")
        return {"last_good_boot": ts, "boot_count": 0}

    def last_good(self):
        return self._read_int(self.good_path)

    def should_quarantine(self):
        return self._read_int(self.count_path) >= self.limit

    def modules_since_good(self, con):
        ts = self.last_good()
        rows = con.execute("SELECT id, installed_at FROM modules").fetchall()
        out = []
        for mid, installed_at in rows:
            out.append((mid, installed_at))
        return out


# ------------------------------------------------------------------- manifest


def repo_meta(root):
    """Persisted repo list: [{name,url,enabled}]"""
    path = os.path.join(root, "repos.json")
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def save_repo_meta(root, repos):
    path = os.path.join(root, "repos.json")
    os.makedirs(root, exist_ok=True)
    with open(path, "w") as f:
        json.dump(repos, f, indent=2)
    return path


def fetch_repo(repo, cache_dir):
    """Fetch and cache a repo index. Returns (entries, cache_path)."""
    os.makedirs(cache_dir, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", repo.name)
    cache = os.path.join(cache_dir, safe + ".json")
    payload = _fetch(repo.url)
    entries = parse_index(payload)
    tmp = cache + ".tmp"
    with open(tmp, "w") as f:
        json.dump(entries, f)
    os.replace(tmp, cache)
    return entries, cache


# ------------------------------------------------------------------ selftest


def selftest():
    tmp = tempfile.mkdtemp(prefix="store-selftest-")
    ok = True

    def chk(name, cond):
        nonlocal ok
        print(("  ok   " if cond else "  FAIL ") + name)
        ok = ok and bool(cond)

    # version compare
    chk("newer by code", is_newer("1.0", 10, "1.0", 9))
    chk("newer by version", is_newer("1.2.0", 0, "1.1.9", 0))
    chk("not newer when equal", not is_newer("2.0", 5, "2.0", 5))
    chk("10 > 9 numerically", is_newer("1.10", 0, "1.9", 0))

    # index parsing, several shapes
    idx = json.dumps(
        {
            "modules": [
                {
                    "id": "a",
                    "name": "A",
                    "version": "1",
                    "versionCode": 1,
                    "zipUrl": "http://x/a.zip",
                    "description": " d ",
                },
                {
                    "moduleId": "b",
                    "moduleName": "B",
                    "versionName": "2",
                    "download": "http://x/b.zip",
                    "sha256": "AB" * 4,
                },
            ]
        }
    ).encode()
    entries = parse_index(idx)
    chk("index parses 2 entries", len(entries) == 2)
    chk("zipUrl alias", entries[0]["zip"] == "http://x/a.zip")
    chk("download alias", entries[1]["zip"] == "http://x/b.zip")
    chk("sha256 normalised lower", entries[1]["sha256"] == ("ab" * 4))
    chk("description stripped", entries[0]["description"] == "d")

    # bare array index
    chk("bare array index", len(parse_index(b'[{"id":"c","name":"C"}]')) == 1)
    chk("bad index rejected", _raises(lambda: parse_index(b"{}")))

    # archive validation
    def mkzip(name, files, prefix=""):
        p = os.path.join(tmp, name)
        with zipfile.ZipFile(p, "w") as z:
            for n, b in files.items():
                z.writestr(prefix + n, b)
        return p

    good = mkzip(
        "good.zip",
        {
            "module.prop": "id=goodmod\nname=Good Mod\nversion=1.2\nversionCode=12\n",
            "service.sh": "#!/system/bin/sh\n",
            "system/etc/x.conf": "1\n",
        },
    )
    v = validate_archive(good)
    chk("validate: id", v["id"] == "goodmod")
    chk("validate: versionCode", v["versionCode"] == 12)
    chk("validate: detects mount", v["has_mount"])
    chk("validate: detects scripts", v["has_scripts"])
    chk("validate: not kpm", not v["has_kpm"])

    nested = mkzip(
        "nested.zip",
        {"module.prop": "id=nest\nname=N\nversion=1\n"},
        prefix="nested-mod/",
    )
    chk("nested module.prop found", validate_archive(nested)["id"] == "nest")

    noprop = mkzip("noprop.zip", {"readme.md": "hi"})
    chk("no module.prop rejected", _raises(lambda: validate_archive(noprop)))

    traversal = mkzip("trav.zip", {"module.prop": "id=t\n", "../../x": "y"})
    chk("path traversal rejected", _raises(lambda: validate_archive(traversal)))

    badid = mkzip("badid.zip", {"module.prop": "id=../../evil\n"})
    chk("invalid id rejected", _raises(lambda: validate_archive(badid)))

    kpm = mkzip(
        "kpm.zip", {"module.prop": "id=k\nname=K\nversion=1\n", "kpm/x.ko": "bin"}
    )
    chk("kpm detected", validate_archive(kpm)["has_kpm"])

    chk("not-a-zip rejected", _raises(lambda: validate_archive(__file__)))

    # download + checksum, via file:// so the test works offline
    dest = os.path.join(tmp, "dl.zip")
    digest = download("file://" + good, dest)
    chk("download via file://", os.path.exists(dest) and len(digest) == 64)
    chk(
        "checksum accepted",
        download("file://" + good, dest, expect_sha256=digest) == digest,
    )
    chk(
        "checksum rejected",
        _raises(lambda: download("file://" + good, dest, expect_sha256="00" * 32)),
    )
    chk("failed checksum removes file", not os.path.exists(dest))

    # repo caching
    index_path = os.path.join(tmp, "index.json")
    with open(index_path, "w") as f:
        json.dump({"modules": [{"id": "r1", "name": "R1", "zipUrl": "z"}]}, f)
    ents, cache = fetch_repo(
        Repo("test", "file://" + index_path), os.path.join(tmp, "cache")
    )
    chk("repo fetched", len(ents) == 1)
    chk("repo cached", os.path.exists(cache))

    # boot guard
    bg = BootGuard(os.path.join(tmp, "st"), limit=3)
    os.makedirs(os.path.join(tmp, "st", "run"), exist_ok=True)
    chk("boot 1", bg.boot()["boot_count"] == 1)
    chk("boot 2 not tripped", not bg.boot()["tripped"])
    b3 = bg.boot()
    chk("boot 3 tripped", b3["tripped"])
    chk("should_quarantine true", bg.should_quarantine())
    bg.mark_good(now=1234)
    chk("mark good resets", not bg.should_quarantine() and bg.last_good() == 1234)
    chk("boot_count reset", bg.boot()["boot_count"] == 1)

    shutil.rmtree(tmp, ignore_errors=True)
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def _raises(fn):
    try:
        fn()
        return False
    except (SystemExit, ValueError, OSError):
        return True


if __name__ == "__main__":
    raise SystemExit(selftest())
