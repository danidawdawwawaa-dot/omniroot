#!/usr/bin/env python3
"""omnirootd - reference userspace daemon for omniroot.

Not an Android binary: this is the reference implementation of the contract the
real daemon must satisfy (ADR-001/002/003). It owns

  * the grant database      (supersedes Magisk's su db + KernelSU App Profile)
  * module lifecycle        (install / enable / disable / remove, Magisk contract)
  * the mount planner       (supersedes the metamodule requirement, ADR-002)
  * backend selection       (app_profile / kernelpatch / userspace, ADR-003)

so the behaviour can be tested on a PC before any C is written.

  omnirootd init [--root DIR]          create the state tree
  omnirootd grant --pkg P --uid N [--profile JSON]
  omnirootd revoke --pkg P
  omnirootd grants
  omnirootd module install <dir-or-zip>
  omnirootd module list
  omnirootd module enable|disable|remove <id>
  omnirootd mount-plan                 what would be mounted where
  omnirootd backend get|set <name>
  omnirootd migrate <magisk|ksu|ap> --from DIR
  omnirootd selftest
"""

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import zipfile

DEFAULT_ROOT = os.environ.get("OMNIROOT_STATE", "/data/adb/omniroot")

BACKENDS = ("app_profile", "kernelpatch", "userspace")

# Module contract adopted from Magisk: these files are the interface.
MODULE_MARKERS = ("module.prop",)
MODULE_SCRIPTS = ("post-fs-data.sh", "service.sh", "boot-completed.sh")
MODULE_FILES = ("system.prop", "sepolicy.rule", "uninstall.sh", "disable", "remove")


class State:
    def __init__(self, root):
        self.root = os.path.abspath(root)

    # ---- paths
    def p(self, *parts):
        return os.path.join(self.root, *parts)

    def db(self):
        return self.p("grants.db")

    # ---- lifecycle
    def init(self):
        for d in ("", "modules", "kpm", "logs", "overlay", "run"):
            os.makedirs(self.p(d) if d else self.root, exist_ok=True)
        con = sqlite3.connect(self.db())
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS grants (
                package   TEXT PRIMARY KEY,
                uid       INTEGER NOT NULL,
                profile   TEXT NOT NULL DEFAULT '{}',
                granted_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS modules (
                id        TEXT PRIMARY KEY,
                name      TEXT,
                version   TEXT,
                enabled   INTEGER NOT NULL DEFAULT 1,
                source    TEXT,
                installed_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
            """
        )
        con.commit()
        con.close()
        if not os.path.exists(self.p("backend")):
            with open(self.p("backend"), "w") as f:
                f.write("userspace\n")
        return self

    # ---- grants
    def _con(self):
        if not os.path.exists(self.db()):
            raise SystemExit("state not initialised: run `omnirootd init` first")
        return sqlite3.connect(self.db())

    def grant(self, pkg, uid, profile=None):
        con = self._con()
        con.execute(
            "INSERT INTO grants(package,uid,profile) VALUES(?,?,?) "
            "ON CONFLICT(package) DO UPDATE SET uid=excluded.uid, profile=excluded.profile",
            (pkg, uid, json.dumps(profile or {})),
        )
        con.commit()
        con.close()
        return {"package": pkg, "uid": uid, "profile": profile or {}}

    def revoke(self, pkg):
        con = self._con()
        cur = con.execute("DELETE FROM grants WHERE package=?", (pkg,))
        con.commit()
        con.close()
        return cur.rowcount > 0

    def grants(self):
        con = self._con()
        rows = con.execute(
            "SELECT package,uid,profile,granted_at FROM grants ORDER BY package"
        ).fetchall()
        con.close()
        return [
            {
                "package": r[0],
                "uid": r[1],
                "profile": json.loads(r[2] or "{}"),
                "granted_at": r[3],
            }
            for r in rows
        ]

    # ---- backend
    def backend_get(self):
        try:
            with open(self.p("backend")) as f:
                b = f.read().strip()
        except OSError:
            return "userspace"
        return b if b in BACKENDS else "userspace"

    def backend_set(self, name):
        if name not in BACKENDS:
            raise SystemExit("backend must be one of: %s" % ", ".join(BACKENDS))
        os.makedirs(self.root, exist_ok=True)
        with open(self.p("backend"), "w") as f:
            f.write(name + "\n")
        return name

    # ---- modules
    def _read_prop(self, path):
        props = {}
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    props[k.strip()] = v.strip()
        except OSError:
            pass
        return props

    def module_install(self, src):
        tmp = None
        if os.path.isdir(src):
            src_dir = src
        elif zipfile.is_zipfile(src):
            tmp = tempfile.mkdtemp(prefix="omniroot-mod-")
            with zipfile.ZipFile(src) as z:
                for n in z.namelist():
                    # refuse traversal
                    if n.startswith("/") or ".." in n.split("/"):
                        raise SystemExit("refusing unsafe path in zip: %s" % n)
                z.extractall(tmp)
            src_dir = tmp
        else:
            raise SystemExit("not a module dir or zip: %s" % src)

        prop_path = os.path.join(src_dir, "module.prop")
        if not os.path.exists(prop_path):
            # some modules nest one level
            for entry in sorted(os.listdir(src_dir)):
                cand = os.path.join(src_dir, entry, "module.prop")
                if os.path.exists(cand):
                    src_dir = os.path.join(src_dir, entry)
                    prop_path = cand
                    break
        if not os.path.exists(prop_path):
            raise SystemExit("no module.prop - not a Magisk/KernelSU/APatch module")

        props = self._read_prop(prop_path)
        mid = props.get("id") or os.path.basename(src_dir.rstrip("/"))
        if not mid:
            raise SystemExit("module.prop has no id")

        dest = self.p("modules", mid)
        if os.path.exists(dest):
            shutil.rmtree(dest)
        shutil.copytree(src_dir, dest)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)

        con = self._con()
        con.execute(
            "INSERT INTO modules(id,name,version,enabled,source) VALUES(?,?,?,1,?) "
            "ON CONFLICT(id) DO UPDATE SET name=excluded.name, version=excluded.version, "
            "enabled=1, source=excluded.source",
            (mid, props.get("name", mid), props.get("version", "?"), src),
        )
        con.commit()
        con.close()
        return {
            "id": mid,
            "name": props.get("name", mid),
            "version": props.get("version", "?"),
            "path": dest,
            "contract": self._contract(dest),
        }

    def _contract(self, path):
        """Which parts of the module contract this module actually uses."""
        used = []
        for f in MODULE_SCRIPTS:
            if os.path.exists(os.path.join(path, f)):
                used.append(f)
        for f in ("system.prop", "sepolicy.rule"):
            if os.path.exists(os.path.join(path, f)):
                used.append(f)
        mounts = []
        for d in ("system", "vendor", "product", "system_ext", "odm"):
            sub = os.path.join(path, d)
            if os.path.isdir(sub):
                for root, _dirs, files in os.walk(sub):
                    if files:
                        mounts.append(os.path.relpath(root, path))
                        break
        return {"scripts": used, "mount_points": mounts}

    def module_list(self):
        con = self._con()
        rows = con.execute(
            "SELECT id,name,version,enabled,installed_at FROM modules ORDER BY id"
        ).fetchall()
        con.close()
        out = []
        for r in rows:
            path = self.p("modules", r[0])
            disabled_flag = os.path.exists(os.path.join(path, "disable"))
            remove_flag = os.path.exists(os.path.join(path, "remove"))
            out.append(
                {
                    "id": r[0],
                    "name": r[1],
                    "version": r[2],
                    "enabled": bool(r[3]) and not disabled_flag and not remove_flag,
                    "pending_remove": remove_flag,
                    "installed_at": r[4],
                    "contract": self._contract(path) if os.path.isdir(path) else {},
                }
            )
        return out

    def module_set_enabled(self, mid, enabled):
        path = self.p("modules", mid)
        if not os.path.isdir(path):
            raise SystemExit("no such module: %s" % mid)
        flag = os.path.join(path, "disable")
        if enabled:
            if os.path.exists(flag):
                os.remove(flag)
        else:
            open(flag, "w").close()
        con = self._con()
        con.execute(
            "UPDATE modules SET enabled=? WHERE id=?", (1 if enabled else 0, mid)
        )
        con.commit()
        con.close()
        return {"id": mid, "enabled": enabled}

    def module_remove(self, mid):
        path = self.p("modules", mid)
        if not os.path.isdir(path):
            raise SystemExit("no such module: %s" % mid)
        shutil.rmtree(path)
        con = self._con()
        con.execute("DELETE FROM modules WHERE id=?", (mid,))
        con.commit()
        con.close()
        return {"id": mid, "removed": True}

    # ---- mount planner (ADR-002: no metamodule needed)
    def mount_plan(self):
        """Decide, per mount point, overlayfs or bind, and flag conflicts."""
        plan = []
        owners = {}
        for m in self.module_list():
            if not m["enabled"]:
                continue
            for mp in m["contract"].get("mount_points", []):
                owners.setdefault(mp, []).append(m["id"])
        for mp, mods in sorted(owners.items()):
            # overlayfs when the kernel supports it and no other module claims it
            mode = "overlay" if len(mods) == 1 else "overlay-stacked"
            plan.append(
                {
                    "mount_point": "/" + mp,
                    "mode": mode,
                    "lower_layers": [self.p("modules", m, mp) for m in mods],
                    "conflict": len(mods) > 1,
                }
            )
        return {
            "backend": self.backend_get(),
            "mounts": plan,
            "notes": [
                "overlayfs preferred; bind-mount fallback when the kernel lacks overlay",
                "no metamodule required (ADR-002)",
            ],
        }

    # ---- migration from an upstream layout
    def migrate(self, flavour, src):
        """Import modules (+ grants where available) from magisk/ksu/ap."""
        if flavour == "magisk":
            moddir = os.path.join(src, "modules")
            grants = None
        elif flavour == "ksu":
            moddir = os.path.join(src, "modules")
            grants = os.path.join(src, "ksud.db")
        elif flavour == "ap":
            moddir = os.path.join(src, "modules")
            grants = None
        else:
            raise SystemExit("flavour must be magisk|ksu|ap")

        imported, skipped = [], []
        if os.path.isdir(moddir):
            for entry in sorted(os.listdir(moddir)):
                path = os.path.join(moddir, entry)
                if not os.path.isdir(path) or entry in ("update", "lost+found"):
                    continue
                try:
                    r = self.module_install(path)
                    imported.append(r["id"])
                except SystemExit as e:
                    skipped.append("%s (%s)" % (entry, e))
        else:
            skipped.append("no modules dir at %s" % moddir)

        grant_count = 0
        if grants and os.path.exists(grants):
            try:
                con = sqlite3.connect(grants)
                for pkg, uid in con.execute(
                    "SELECT package, uid FROM policies"
                ).fetchall():
                    self.grant(pkg, uid)
                    grant_count += 1
                con.close()
            except sqlite3.Error as e:
                skipped.append("grants: %s" % e)

        return {
            "flavour": flavour,
            "from": src,
            "modules_imported": imported,
            "grants_imported": grant_count,
            "skipped": skipped,
        }


# ------------------------------------------------------------------ selftest


def selftest():
    tmp = tempfile.mkdtemp(prefix="omnirootd-selftest-")
    ok = True

    def chk(name, cond):
        nonlocal ok
        print(("  ok   " if cond else "  FAIL ") + name)
        ok = ok and bool(cond)

    st = State(tmp).init()
    chk("init creates state tree", os.path.isdir(st.p("modules")))
    chk("default backend is userspace", st.backend_get() == "userspace")

    st.grant(
        "com.example.app", 10123, {"selinux": "u:r:su:s0", "caps": ["CAP_NET_ADMIN"]}
    )
    g = st.grants()
    chk("grant recorded", len(g) == 1 and g[0]["package"] == "com.example.app")
    chk("grant profile kept", g[0]["profile"]["caps"] == ["CAP_NET_ADMIN"])
    st.grant("com.example.app", 10123, {"selinux": "u:r:su:s0"})
    chk("grant upsert not duplicate", len(st.grants()) == 1)
    chk("revoke works", st.revoke("com.example.app") and st.grants() == [])

    # a Magisk-shaped module
    mod = os.path.join(tmp, "src", "demo")
    os.makedirs(os.path.join(mod, "system", "etc"), exist_ok=True)
    with open(os.path.join(mod, "module.prop"), "w") as f:
        f.write("id=demo\nname=Demo Module\nversion=1.2.3\n")
    open(os.path.join(mod, "service.sh"), "w").close()
    with open(os.path.join(mod, "system", "etc", "demo.conf"), "w") as f:
        f.write("x=1\n")

    r = st.module_install(mod)
    chk("module installed", r["id"] == "demo")
    chk("contract detects service.sh", "service.sh" in r["contract"]["scripts"])
    chk("contract detects system mount", "system/etc" in r["contract"]["mount_points"])

    listed = st.module_list()
    chk("module listed enabled", len(listed) == 1 and listed[0]["enabled"])

    plan = st.mount_plan()
    chk(
        "mount plan has one overlay",
        len(plan["mounts"]) == 1 and plan["mounts"][0]["mode"] == "overlay",
    )

    st.module_set_enabled("demo", False)
    chk("disable flag respected", st.module_list()[0]["enabled"] is False)
    chk("disabled module not mounted", st.mount_plan()["mounts"] == [])
    st.module_set_enabled("demo", True)

    # second module claiming the same mount point -> conflict
    mod2 = os.path.join(tmp, "src", "demo2")
    os.makedirs(os.path.join(mod2, "system", "etc"), exist_ok=True)
    with open(os.path.join(mod2, "module.prop"), "w") as f:
        f.write("id=demo2\nname=Demo Two\nversion=0.1\n")
    with open(os.path.join(mod2, "system", "etc", "other.conf"), "w") as f:
        f.write("y=2\n")
    st.module_install(mod2)
    plan = st.mount_plan()
    chk("conflict detected", any(m["conflict"] for m in plan["mounts"]))
    chk("stacked layers", plan["mounts"][0]["mode"] == "overlay-stacked")

    # zip install + traversal refusal
    zpath = os.path.join(tmp, "mod.zip")
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr("module.prop", "id=zipped\nname=Zipped\nversion=2\n")
    chk("zip module installs", st.module_install(zpath)["id"] == "zipped")

    evil = os.path.join(tmp, "evil.zip")
    with zipfile.ZipFile(evil, "w") as z:
        z.writestr("module.prop", "id=evil\n")
        z.writestr("../../escape.txt", "pwned")
    try:
        st.module_install(evil)
        chk("zip traversal refused", False)
    except SystemExit:
        chk("zip traversal refused", True)

    chk(
        "backend switch",
        st.backend_set("app_profile") == "app_profile"
        and st.backend_get() == "app_profile",
    )
    chk("bad backend refused", _raises(lambda: st.backend_set("nonsense")))

    chk("module remove", st.module_remove("demo2")["removed"])

    shutil.rmtree(tmp, ignore_errors=True)
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def _raises(fn):
    try:
        fn()
        return False
    except SystemExit:
        return True


# ------------------------------------------------------------------ cli


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="omnirootd",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--root", default=DEFAULT_ROOT, help="state dir (default %(default)s)"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init")
    sub.add_parser("grants")
    sub.add_parser("mount-plan")
    sub.add_parser("selftest")

    g = sub.add_parser("grant")
    g.add_argument("--pkg", required=True)
    g.add_argument("--uid", type=int, required=True)
    g.add_argument("--profile", default="{}", help="JSON profile")

    r = sub.add_parser("revoke")
    r.add_argument("--pkg", required=True)

    b = sub.add_parser("backend")
    b.add_argument("action", choices=["get", "set"])
    b.add_argument("name", nargs="?")

    m = sub.add_parser("module")
    m.add_argument("action", choices=["install", "list", "enable", "disable", "remove"])
    m.add_argument("arg", nargs="?")

    mi = sub.add_parser("migrate")
    mi.add_argument("flavour", choices=["magisk", "ksu", "ap"])
    mi.add_argument("--from", dest="src", required=True)

    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        return selftest()

    st = State(a.root)
    if a.cmd == "init":
        st.init()
        print(json.dumps({"root": st.root, "backend": st.backend_get()}, indent=2))
    elif a.cmd == "grant":
        print(json.dumps(st.grant(a.pkg, a.uid, json.loads(a.profile)), indent=2))
    elif a.cmd == "revoke":
        print(json.dumps({"package": a.pkg, "revoked": st.revoke(a.pkg)}, indent=2))
    elif a.cmd == "grants":
        print(json.dumps(st.grants(), indent=2))
    elif a.cmd == "backend":
        if a.action == "get":
            print(st.backend_get())
        else:
            print(st.backend_set(a.name))
    elif a.cmd == "mount-plan":
        print(json.dumps(st.mount_plan(), indent=2))
    elif a.cmd == "module":
        if a.action == "install":
            print(json.dumps(st.module_install(a.arg), indent=2))
        elif a.action == "list":
            print(json.dumps(st.module_list(), indent=2))
        elif a.action == "enable":
            print(json.dumps(st.module_set_enabled(a.arg, True), indent=2))
        elif a.action == "disable":
            print(json.dumps(st.module_set_enabled(a.arg, False), indent=2))
        elif a.action == "remove":
            print(json.dumps(st.module_remove(a.arg), indent=2))
    elif a.cmd == "migrate":
        print(json.dumps(st.migrate(a.flavour, a.src), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
