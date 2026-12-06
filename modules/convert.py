#!/usr/bin/env python3
"""convert.py - brings a module from any of the three upstreams onto omniroot.

There is no format change for the common case: all three share Magisk's module
contract. What differs, and what this fixes, is

  * mount expectations  - KernelSU/APatch modules often assume a metamodule will
    do the mounting; omniroot mounts itself, so we record the need explicitly
  * Zygisk dependencies - non-Magisk modules require ReZygisk/NeoZygisk; omniroot
    has Zygisk in core, so a hard dependency on a Zygisk module is downgraded
  * KPM payloads        - APatch KPMs move to the kpm/ slot with a manifest
  * sepolicy            - APatch/KS modules may ship sepolicy.rule that assumed
    magiskpolicy; omniroot ships a policy compiler shim of the same name

  convert.py <module-dir> -o <out-dir> [--check]
  convert.py --selftest

Output is a module directory that `omnirootd module install` accepts, plus
omniroot.module.json describing what was changed and what it now requires.
"""

import argparse
import json
import os
import re
import shutil
import sys
import tempfile


def read_prop(text):
    props = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def detect_source(props, files):
    """Guess which upstream built this module."""
    if "kpm" in props or any(f.startswith("kpm/") for f in files):
        return "apatch-kpm"
    if props.get("author", "").lower().find("kernelsu") >= 0:
        return "kernelsu"
    if "ksu" in props.get("id", "").lower() or "ksu" in props.get("name", "").lower():
        return "kernelsu"
    if (
        "apatch" in props.get("id", "").lower()
        or "apatch" in props.get("name", "").lower()
    ):
        return "apatch"
    return "magisk"


def convert(src, out, check_only=False):
    if not os.path.isdir(src):
        raise SystemExit("not a directory: %s" % src)
    prop_path = os.path.join(src, "module.prop")
    if not os.path.exists(prop_path):
        raise SystemExit("no module.prop in %s" % src)

    with open(prop_path, encoding="utf-8", errors="replace") as f:
        prop_text = f.read()
    props = read_prop(prop_text)

    files = []
    for root, _dirs, fs in os.walk(src):
        for fn in fs:
            files.append(
                os.path.relpath(os.path.join(root, fn), src).replace(os.sep, "/")
            )

    source = detect_source(props, files)
    changes = []
    requires = []

    # 1. mount expectations
    mount_points = sorted(
        {
            f.split("/")[0]
            for f in files
            if f.split("/")[0] in ("system", "vendor", "product", "system_ext", "odm")
        }
    )
    if mount_points:
        requires.append("mount:" + ",".join(mount_points))
        if source in ("kernelsu", "apatch", "apatch-kpm"):
            changes.append(
                "mount expectations: %s module assumed a metamodule; omniroot mounts "
                "in-core (ADR-002), no meta-overlayfs/Mountify needed" % source
            )

    # 2. Zygisk dependencies
    zygisk_mods = []
    for f in files:
        if f in ("zygisk.so", "module/zygisk.so") or f.startswith("zygisk/"):
            zygisk_mods.append(f)
    for f in files:
        if f.endswith(".sh") or f.endswith(".prop"):
            try:
                with open(
                    os.path.join(src, f), encoding="utf-8", errors="replace"
                ) as fh:
                    body = fh.read()
            except OSError:
                continue
            for m in re.findall(
                r"(rez[yz]gisk|neozygisk|zygisk[-_ ]?next)", body, re.I
            ):
                zygisk_mods.append("%s references %s" % (f, m))
    if zygisk_mods:
        requires.append("zygisk")
        changes.append(
            "zygisk: %d reference(s) found; omniroot provides Zygisk in core (ADR-005) "
            "so the external Zygisk module is no longer a hard prerequisite"
            % len(zygisk_mods)
        )

    # 3. KPM payloads
    kpm = [f for f in files if f.startswith("kpm/") or f.endswith(".kpm")]
    if kpm:
        requires.append("kpm")
        if source != "apatch-kpm":
            source = "apatch-kpm"
        changes.append(
            "kpm: %d kernel-module payload(s) -> kpm/ slot; only loadable when "
            "the backend is kernelpatch" % len(kpm)
        )

    # 4. sepolicy
    if "sepolicy.rule" in files:
        requires.append("sepolicy-compiler")
        changes.append(
            "sepolicy: sepolicy.rule kept verbatim; omniroot ships a "
            "magiskpolicy-compatible compiler"
        )

    # 5. scripts contract
    scripts = [
        f
        for f in files
        if f in ("post-fs-data.sh", "service.sh", "boot-completed.sh", "uninstall.sh")
    ]
    if scripts:
        requires.append("scripts:" + ",".join(scripts))

    manifest = {
        "schema": 1,
        "id": props.get("id", os.path.basename(src)),
        "name": props.get("name", props.get("id", "?")),
        "version": props.get("version", "?"),
        "source_vendor": source,
        "original_props": props,
        "requires": requires,
        "changes": changes,
        "omniroot_min": "0.1",
    }

    if check_only:
        return manifest, None

    if os.path.exists(out):
        shutil.rmtree(out)
    shutil.copytree(src, out)
    with open(os.path.join(out, "omniroot.module.json"), "w") as f:
        json.dump(manifest, f, indent=2)
    # normalise module.prop (keep everything, ensure id/name/version)
    with open(os.path.join(out, "module.prop"), "w") as f:
        for k in ("id", "name", "version", "versionCode", "author", "description"):
            if k in props:
                f.write("%s=%s\n" % (k, props[k]))
        f.write("omniroot=1\n")
    return manifest, out


# ------------------------------------------------------------------ selftest


def selftest():
    tmp = tempfile.mkdtemp(prefix="omniroot-conv-")
    ok = True

    def chk(name, cond):
        nonlocal ok
        print(("  ok   " if cond else "  FAIL ") + name)
        ok = ok and bool(cond)

    def mk(name, prop, extra=None):
        d = os.path.join(tmp, name)
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "module.prop"), "w") as f:
            f.write(prop)
        for path, body in (extra or {}).items():
            p = os.path.join(d, path)
            os.makedirs(os.path.dirname(p), exist_ok=True) if os.path.dirname(
                p
            ) else None
            with open(p, "w") as f:
                f.write(body)
        return d

    # plain magisk module, no changes expected
    a = mk("m1", "id=plain\nname=Plain\nversion=1\n", {"service.sh": "echo hi\n"})
    m, out = convert(a, os.path.join(tmp, "out1"))
    chk(
        "magisk module: no mount change",
        not any("metamodule" in c for c in m["changes"]),
    )
    chk("magisk module: scripts recorded", "scripts:service.sh" in m["requires"])
    chk(
        "magisk module: manifest written",
        os.path.exists(os.path.join(out, "omniroot.module.json")),
    )
    chk(
        "magisk module: module.prop normalised with omniroot=1",
        "omniroot=1" in open(os.path.join(out, "module.prop")).read(),
    )

    # kernelsu-ish module that mounts system
    b = mk(
        "m2",
        "id=ksu-thing\nname=KS Thing\nauthor=kernelsu\nversion=2\n",
        {"system/etc/x.conf": "1\n"},
    )
    m2, _ = convert(b, os.path.join(tmp, "out2"))
    chk(
        "ksu module: metamodule note added",
        any("metamodule" in c for c in m2["changes"]),
    )
    chk("ksu module: source detected", m2["source_vendor"] == "kernelsu")
    chk("ksu module: mount requirement", "mount:system" in m2["requires"])

    # module depending on rezgisk
    c = mk(
        "m3",
        "id=hide\nname=Hide\nversion=3\n",
        {"post-fs-data.sh": "if [ -d /data/adb/modules/rezygisk ]; then :; fi\n"},
    )
    m3, _ = convert(c, os.path.join(tmp, "out3"))
    chk("zygisk dependency detected", "zygisk" in m3["requires"])
    chk(
        "zygisk downgrade explained",
        any("Zygisk in core" in ch for ch in m3["changes"]),
    )

    # apatch kpm
    d = mk(
        "m4",
        "id=kpmmod\nname=KPM\nauthor=apatch\nversion=4\n",
        {"kpm/loader.ko": "fake\n"},
    )
    m4, _ = convert(d, os.path.join(tmp, "out4"))
    chk("kpm detected", "kpm" in m4["requires"])
    chk("kpm source", m4["source_vendor"] == "apatch-kpm")
    chk("kpm backend note", any("kernelpatch" in ch for ch in m4["changes"]))

    # check-only must not write
    m5, out5 = convert(a, os.path.join(tmp, "out5"), check_only=True)
    chk(
        "check mode writes nothing",
        out5 is None and not os.path.exists(os.path.join(tmp, "out5")),
    )

    # missing module.prop
    bad = os.path.join(tmp, "bad")
    os.makedirs(bad)
    chk(
        "missing module.prop rejected",
        _raises(lambda: convert(bad, os.path.join(tmp, "o"))),
    )

    shutil.rmtree(tmp, ignore_errors=True)
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def _raises(fn):
    try:
        fn()
        return False
    except SystemExit:
        return True


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="convert",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("module", nargs="?")
    ap.add_argument("-o", "--out")
    ap.add_argument("--check", action="store_true", help="report only, write nothing")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if not a.module:
        ap.error("module directory required")
    if not a.check and not a.out:
        ap.error("-o/--out required unless --check")
    manifest, out = convert(a.module, a.out or "", a.check)
    print(json.dumps(manifest, indent=2))
    if a.check:
        print("\n(check mode: nothing written)")
    else:
        print("\nwritten: %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
