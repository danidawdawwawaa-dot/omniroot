#!/usr/bin/env python3
"""kernistd - reference userspace daemon for kernist.

Not an Android binary: this is the reference implementation of the contract the
real daemon must satisfy (ADR-001/002/003). It owns

  * the grant database      (supersedes Magisk's su db + KernelSU App Profile)
  * module lifecycle        (install / enable / disable / remove, Magisk contract)
  * the mount planner       (supersedes the metamodule requirement, ADR-002)
  * backend selection       (app_profile / kernelpatch / userspace, ADR-003)

so the behaviour can be tested on a PC before any C is written.

  kernistd init [--root DIR]          create the state tree
  kernistd grant --pkg P --uid N [--profile JSON]
  kernistd revoke --pkg P
  kernistd grants
  kernistd module install <dir-or-zip>
  kernistd module list
  kernistd module enable|disable|remove <id>
  kernistd mount-plan                 what would be mounted where
  kernistd backend get|set <name>
  kernistd migrate <magisk|ksu|ap> --from DIR
  kernistd selftest
"""

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import store  # noqa: E402  (module ecosystem: repos, updates, safety)
import backends  # noqa: E402  (merged enforcement: layers, not a choice)
import supervisor  # noqa: E402  (the three vendored daemons, started together)
import engines  # noqa: E402  (one layer: superkey, hiding, ecosystem)

DEFAULT_ROOT = os.environ.get("KERNIST_STATE", "/data/adb/kernist")


def _daemon(args):
    """Long-running supervisor mode: `kernistd --daemon [--early-boot]`.

    This is what the boot hook and the module's service.sh start. Its job is
    narrow and honest: keep the three upstream daemons up (supervisor.py) and
    record what really happened in <root>/logs/daemon.log. It does not serve a
    socket: the manager invokes the CLI, and this process exists so the stack
    is up and observable in /proc (supervisor.running() scans for it too).

    --early-boot only labels the log: the same loop runs before or after zygote.
    """
    import signal

    root = args.root
    logs = os.path.join(root, "logs")
    os.makedirs(logs, exist_ok=True)
    log_path = os.path.join(logs, "daemon.log")
    pid_path = os.path.join(root, "kernistd.pid")
    stop = {"now": False}

    def _stop(signum, frame):
        stop["now"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    def log(msg):
        with open(log_path, "a") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))

    with open(pid_path, "w") as f:
        f.write("%d\n" % os.getpid())
    log(
        "daemon start (pid %d, early_boot=%s, root=%s)"
        % (os.getpid(), args.early_boot, root)
    )

    last = {}
    try:
        while not stop["now"]:
            for res in supervisor.start_all(root=root):
                state = (res["started"], res["why"])
                if last.get(res["layer"]) != state:
                    log(
                        "layer %s: started=%s (%s)"
                        % (res["layer"], res["started"], res["why"])
                    )
                    last[res["layer"]] = state
            # Sleep in short slices so SIGTERM is honoured promptly.
            for _ in range(60):
                if stop["now"]:
                    break
                time.sleep(1)
    finally:
        log("daemon stop")
        try:
            os.unlink(pid_path)
        except OSError:
            pass
    return 0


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

    # ---- activity log
    def event(self, kind, **fields):
        """Append one JSON line to logs/events.jsonl.

        Everything that mutates state goes through here, so the manager can show
        an activity feed instead of guessing. Never raises: a logging failure
        must not fail the operation the user asked for.
        """
        rec = {
            "at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "ts": int(time.time()),
            "kind": kind,
        }
        rec.update(fields)
        try:
            os.makedirs(self.p("logs"), exist_ok=True)
            with open(self.p("logs", "events.jsonl"), "a") as f:
                f.write(json.dumps(rec, sort_keys=True) + "\n")
        except OSError:
            pass
        return rec

    def events(self, limit=100, kind=None):
        path = self.p("logs", "events.jsonl")
        try:
            with open(path) as f:
                lines = f.readlines()
        except OSError:
            return []
        out = []
        for line in lines[-limit * 3 :]:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if kind and rec.get("kind") != kind:
                continue
            out.append(rec)
        return out[-limit:][::-1]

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
            raise SystemExit("state not initialised: run `kernistd init` first")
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
        self.event("grant", package=pkg, uid=uid)
        return {"package": pkg, "uid": uid, "profile": profile or {}}

    def revoke(self, pkg):
        con = self._con()
        cur = con.execute("DELETE FROM grants WHERE package=?", (pkg,))
        con.commit()
        con.close()
        if cur.rowcount > 0:
            self.event("revoke", package=pkg)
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
        """The composition mode, not a single chosen upstream.

        Kept as a single string because `backend get` is in the manager's JSON
        contract: `merged` when every layer is present, `partial` for some,
        `single` for one, `none` for nothing. Layer detail is in `backends()`.
        """
        return self.backends_desc()["mode"]

    def backends_desc(self):
        """Probe which layers this device actually has, and compose them.

        Two sources of truth, in priority order:

        1. **Observed daemon state** (`supervisor.status()`) -- is ksud/apd/magiskd
           actually installed and running? This is what ADR-009 makes possible:
           the vendored daemons are real, so we can just look.
        2. **Recorded overrides** (`layers.json`) from `backend set`, for the case
           where the user has installed a layer we cannot see from the state dir.

        A layer is only claimed if one of those says its provider is present.
        `enforced` stays False unless the daemon is actually *running* -- an
        installed binary that is not up enforces nothing.
        """
        obs = supervisor.status(root=self.root)
        probe = {
            # a layer counts as available if its daemon is installed OR the
            # user explicitly recorded it
            "app_profile": obs["grants"]["installed"] or obs["grants"]["running"],
            "kernelpatch": obs["kernel"]["installed"] or obs["kernel"]["running"],
            "userspace": True,
        }
        try:
            with open(self.p("layers.json")) as f:
                recorded = json.load(f)
            probe.update({k: v for k, v in recorded.items() if k in probe})
        except (OSError, ValueError):
            pass

        desc = backends.compose(probe)
        # Downgrade `enforced` to what the supervisor can actually prove.
        for layer, daemon_key in (("grants", "grants"), ("kernel", "kernel")):
            if layer in desc["layers"] and not obs[daemon_key]["running"]:
                desc["layers"][layer]["enforced"] = False
        desc["observed"] = {k: obs[k] for k in ("grants", "kernel", "mount")}
        desc["shared_module_store"] = obs["shared_module_store"]

        # ADR-010: one layer, three engines. `layer`/`provider`/`domains` describe
        # the Kernist layer itself; the fields above are kept because they are
        # what the manager already parses and they are still true statements.
        desc["layer"] = engines.describe(caps=self._engine_caps(obs))["domains"]
        desc["engine_caps"] = self._engine_caps(obs)
        desc["superkey"] = self.superkey().info()
        desc["hiding"] = {
            "profile": self.hide_profile(),
            "denied": sorted(self.denied()),
            "plan": engines.hide_plan(self.hide_profile(), self.denied()),
        }
        desc["ecosystem"] = engines.module_spec()
        return desc

    def _engine_caps(self, obs):
        """Which domains this device can actually enforce, from observed facts.

        `mount` is only true when there is a real module store to mount over AND
        we are root; claiming an enforced mount layer without root is the exact
        lie ADR-002 exists to prevent.
        """
        return {
            "grants": bool(obs["grants"]["installed"] or obs["grants"]["running"]),
            "kernel": bool(obs["kernel"]["installed"] or obs["kernel"]["running"]),
            "mount": bool(obs["shared_module_store"]) and os.geteuid() == 0,
        }

    # ------------------------------------------------------------ superkey

    def superkey(self):
        """The per-boot ephemeral key (ADR-004), created on first use."""
        sk = getattr(self, "_superkey", None)
        if sk is None:
            sk = engines.Superkey(path=engines.default_path(self.root))
            self._superkey = sk
        return sk

    def superkey_sign(self, body):
        sk = self.superkey()
        return {"body": body, "signature": sk.sign(body), "key_id": sk.key_id}

    def superkey_verify(self, body, signature):
        sk = self.superkey()
        return {"body": body, "valid": sk.verify(body, signature), "key_id": sk.key_id}

    def superkey_rotate(self):
        key = self.superkey().rotate()
        # Never print the key: the manager only needs to know it changed, and a
        # rotated key must be re-fetched through the authenticated channel.
        return {"rotated": True, "info": self.superkey().info(), "bytes": len(key)}

    # -------------------------------------------------------------- hiding

    def hide_profile(self):
        try:
            with open(self.p("hide.json")) as f:
                prof = json.load(f).get("profile")
            if prof in engines.HIDE_PROFILES:
                return prof
        except (OSError, ValueError):
            pass
        return engines.DEFAULT_HIDE_PROFILE

    def denied(self):
        """Packages on the denylist -- the set hiding is applied to."""
        try:
            with open(self.p("deny.json")) as f:
                return set(json.load(f).get("packages", []))
        except (OSError, ValueError):
            return set()

    def set_hide_profile(self, profile):
        if profile not in engines.HIDE_PROFILES:
            raise ValueError(
                "unknown hide profile %r (have: %s)"
                % (profile, ", ".join(sorted(engines.HIDE_PROFILES)))
            )
        self._write_json("hide.json", {"profile": profile})
        return {
            "profile": profile,
            "plan": engines.hide_plan(profile, self.denied()),
        }

    # -------------------------------------------------------- gaming / clock

    def gaming_profile(self):
        try:
            with open(self.p("gaming.json")) as f:
                prof = json.load(f).get("profile")
            if prof in engines.GAMING_PROFILES:
                return prof
        except (OSError, ValueError):
            pass
        return engines.DEFAULT_GAMING_PROFILE

    def set_gaming_profile(self, profile):
        if profile not in engines.GAMING_PROFILES:
            raise ValueError(
                "unknown gaming profile %r (have: %s)"
                % (profile, ", ".join(sorted(engines.GAMING_PROFILES)))
            )
        self._write_json("gaming.json", {"profile": profile})
        return engines.gaming_plan(profile)

    def clock_plan(self):
        try:
            with open(self.p("clock.json")) as f:
                o = json.load(f)
        except (OSError, ValueError):
            o = {}
        return engines.clock_plan(
            o.get("governor", "schedutil"),
            int(o.get("min_mhz", 600)),
            int(o.get("max_mhz", 3200)),
        )

    def set_clock(self, governor, min_mhz, max_mhz):
        plan = engines.clock_plan(governor, min_mhz, max_mhz)  # validates first
        self._write_json(
            "clock.json",
            {"governor": governor, "min_mhz": min_mhz, "max_mhz": max_mhz},
        )
        return plan

    # ------------------------------------------------------------- identity
    #
    # `hide` says what to suppress for a given app. `identity` is the other
    # half: what an app measures, which persona the device claims, and what
    # still leaks right now. Two commands, because "audit" and "set" are
    # different questions and merging them would hide the audit behind a write.

    def identity(self):
        try:
            with open(self.p("identity.json")) as f:
                name = json.load(f).get("identity")
            if name in engines.IDENTITIES:
                return name
        except (OSError, ValueError):
            pass
        return engines.DEFAULT_IDENTITY

    def set_identity(self, name):
        if name not in engines.IDENTITIES:
            raise ValueError(
                "unknown identity %r (have: %s)"
                % (name, ", ".join(sorted(engines.IDENTITIES)))
            )
        self._write_json("identity.json", {"identity": name})
        return {"identity": name, "plan": engines.identity_plan(name)}

    def identity_status(self, root=""):
        """Persona plus a live audit, in one answer."""
        name = self.identity()
        return {
            "identity": name,
            "plan": engines.identity_plan(name),
            "audit": engines.identity_probe(
                engines.identity_facts_host(root or self.root)
            ),
        }

    def deny(self, pkg, on=True):
        cur = self.denied()
        if on:
            cur.add(pkg)
        else:
            cur.discard(pkg)
        self._write_json("deny.json", {"packages": sorted(cur)})
        return {
            "package": pkg,
            "denied": on,
            "packages": sorted(cur),
            "plan": engines.hide_plan(self.hide_profile(), cur),
        }

    # ---- root presets / per-app kernel flags

    def root_preset(self):
        try:
            with open(self.p("root.json")) as f:
                name = json.load(f).get("preset")
            if name in engines.ROOT_PRESETS:
                return name
        except (OSError, ValueError):
            pass
        return "standard"

    def set_root_preset(self, name):
        plan = engines.root_preset_plan(name)  # raises on unknown
        self._write_json("root.json", {"preset": name})
        return plan

    def root_status(self):
        name = self.root_preset()
        return {
            "preset": name,
            "presets": sorted(engines.ROOT_PRESETS),
            "plan": engines.root_preset_plan(name),
            "compat": engines.device_compat_plan(self.backend_get()),
            "kernel": engines.kernel_plan(self.kernel_flags()),
        }

    def kernel_flags(self):
        try:
            with open(self.p("kernel-flags.json")) as f:
                return [
                    x
                    for x in json.load(f).get("enabled", [])
                    if x in engines.KERNEL_FLAGS
                ]
        except (OSError, ValueError):
            return []

    def set_kernel_flags(self, flags):
        unknown = [f for f in flags if f not in engines.KERNEL_FLAGS]
        if unknown:
            raise ValueError(
                "unknown kernel flag %r (have: %s)"
                % (unknown[0], ", ".join(sorted(engines.KERNEL_FLAGS)))
            )
        self._write_json("kernel-flags.json", {"enabled": sorted(set(flags))})
        return engines.kernel_plan(flags)

    # ---- rom / kernel builder

    def rom_build(self, base="stock", out=None, advanced=None):
        """Assemble a ROM build project on disk and return its plan."""
        plan = engines.rom_plan(base, {"advanced": advanced or {}})
        plan["project"] = engines.assemble_rom_project(plan, out)
        return plan

    def kernel_build(self, source="stock", out=None, defconfig=None, advanced=None):
        """Assemble a kernel build project on disk and return its plan."""
        plan = engines.kernel_build_plan(
            source, defconfig=defconfig, flags={"advanced": advanced or {}}
        )
        plan["project"] = engines.assemble_kernel_project(plan, out)
        return plan

    def _write_json(self, name, obj):
        tmp = self.p(name) + ".tmp"
        with open(tmp, "w") as f:
            json.dump(obj, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.p(name))

    def backend_set(self, name):
        """Record that a layer's provider is present.

        `app_profile` / `kernelpatch` / `userspace` are still accepted -- they
        now mean "this device has this layer", not "use this instead of the
        others". `merged` clears the overrides and re-probes.
        """
        if name == "merged":
            try:
                os.unlink(self.p("layers.json"))
            except OSError:
                pass
            desc = self.backends_desc()
            self.event("backends", mode=desc["mode"], active=",".join(desc["active"]))
            return desc["mode"]
        if name not in BACKENDS:
            raise SystemExit("expected one of: %s, merged" % ", ".join(BACKENDS))
        try:
            with open(self.p("layers.json")) as f:
                cur = json.load(f)
            if not isinstance(cur, dict):
                cur = {}
        except (OSError, ValueError):
            cur = {}
        cur[name] = True
        os.makedirs(self.root, exist_ok=True)
        with open(self.p("layers.json"), "w") as f:
            json.dump(cur, f, indent=2)
        desc = self.backends_desc()
        self.event(
            "backends", mode=desc["mode"], active=",".join(desc["active"]), added=name
        )
        return desc["mode"]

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
            tmp = tempfile.mkdtemp(prefix="kernist-mod-")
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
        self.event(
            "install",
            module=mid,
            version=props.get("version", "?"),
            source=src,
            path=dest,
        )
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
        self.event("enable" if enabled else "disable", module=mid)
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
        self.event("remove", module=mid)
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

        self.event(
            "migrate",
            **{
                "from": flavour,
                "source": src,
                "modules": len(imported),
                "grants": grant_count,
            },
        )
        return {
            "flavour": flavour,
            "from": src,
            "modules_imported": imported,
            "grants_imported": grant_count,
            "skipped": skipped,
        }

    # ---- module ecosystem (store.py)
    def repos(self):
        return store.repo_meta(self.root)

    def repo_add(self, name, url, enabled=True):
        repos = [r for r in self.repos() if r.get("name") != name]
        repos.append({"name": name, "url": url, "enabled": enabled})
        store.save_repo_meta(self.root, repos)
        return repos

    def repo_remove(self, name):
        repos = [r for r in self.repos() if r.get("name") != name]
        store.save_repo_meta(self.root, repos)
        return repos

    def repo_refresh(self):
        """Fetch every enabled repo; return entries with update info merged in."""
        installed = {m["id"]: m for m in self.module_list()}
        out = {"repos": [], "available": [], "updates": [], "errors": []}
        cache_dir = self.p("cache")
        for r in self.repos():
            if not r.get("enabled", True):
                continue
            try:
                entries, _ = store.fetch_repo(
                    store.Repo(r["name"], r["url"]), cache_dir
                )
            except Exception as e:
                out["errors"].append({"repo": r["name"], "error": str(e)})
                continue
            out["repos"].append(
                {"name": r["name"], "url": r["url"], "count": len(entries)}
            )
            for e in entries:
                e = dict(e, repo=r["name"])
                local = installed.get(e["id"])
                e["installed"] = bool(local)
                if local:
                    e["installed_version"] = local["version"]
                    e["update_available"] = store.is_newer(
                        e["version"],
                        e["versionCode"],
                        local["version"],
                        store._as_int(local.get("versionCode")),
                    )
                    if e["update_available"]:
                        out["updates"].append(e)
                out["available"].append(e)
        return out

    def module_install_url(self, url, sha256=None, keep=False):
        """Download, validate, then install. Never installs an unvalidated zip."""
        os.makedirs(self.p("cache"), exist_ok=True)
        dest = self.p("cache", "download-%d.zip" % int(time.time() * 1000))
        try:
            digest = store.download(url, dest, expect_sha256=sha256)
            info = store.validate_archive(dest)
            res = self.module_install(dest)
            res["sha256"] = digest
            res["archive"] = info["archive"]
            return res
        finally:
            if not keep:
                try:
                    os.remove(dest)
                except OSError:
                    pass

    def module_update_all(self, dry_run=False):
        """Install every available update, newest first."""
        report = {"updated": [], "skipped": [], "failed": []}
        for e in self.repo_refresh()["updates"]:
            if not e.get("zip"):
                report["skipped"].append({"id": e["id"], "why": "no download url"})
                continue
            if dry_run:
                report["updated"].append(
                    {"id": e["id"], "to": e["version"], "dry_run": True}
                )
                continue
            try:
                self.module_install_url(e["zip"], e.get("sha256"))
                report["updated"].append({"id": e["id"], "to": e["version"]})
            except Exception as ex:
                report["failed"].append({"id": e["id"], "error": str(ex)})
        return report

    # ---- bootloop protection (Magisk --bootloop-protect equivalent)
    def _guard(self):
        return store.BootGuard(self.root)

    def boot(self):
        g = self._guard()
        res = g.boot()
        if res["tripped"]:
            q = self.quarantine_recent()
            res["quarantined"] = q
            # `module` is the field the manager renders as the subject line;
            # `modules` keeps the structured list for anything else.
            self.event("bootloop_quarantine", module=", ".join(q) or "-", modules=q)
        return res

    def boot_good(self):
        """Mark this boot healthy and remember which modules were enabled."""
        enabled = [m["id"] for m in self.module_list() if m["enabled"]]
        os.makedirs(self.p("run"), exist_ok=True)
        with open(self._enabled_snapshot_path(), "w") as f:
            json.dump({"at": int(time.time()), "enabled": enabled}, f)
        return self._guard().mark_good()

    def _enabled_snapshot_path(self):
        return self.p("run", "last_good_modules.json")

    def quarantine_recent(self):
        """Disable modules that are new since the last healthy boot.

        If nothing is new (the bootloop came from an in-place update, for
        example), fall back to disabling everything enabled — same choice Magisk
        makes: booting without modules beats not booting.
        """
        snapshot = {}
        try:
            with open(self._enabled_snapshot_path()) as f:
                snapshot = json.load(f)
        except (OSError, ValueError):
            pass
        known = set(snapshot.get("enabled") or [])
        last_good = snapshot.get("at") or self._guard().last_good()

        suspects = []
        for m in self.module_list():
            if not m["enabled"]:
                continue
            if m["id"] not in known:
                suspects.append(m["id"])
                continue
            try:
                ts = int(
                    time.mktime(time.strptime(m["installed_at"], "%Y-%m-%d %H:%M:%S"))
                )
            except (TypeError, ValueError):
                ts = 0
            if ts >= last_good:
                suspects.append(m["id"])

        if not suspects:
            suspects = [m["id"] for m in self.module_list() if m["enabled"]]

        quarantined = []
        for mid in suspects:
            try:
                self.module_set_enabled(mid, False)
                quarantined.append(mid)
            except SystemExit:
                pass
        if quarantined:
            with open(self.p("logs", "quarantine.log"), "a") as f:
                f.write(
                    "%s quarantined: %s\n"
                    % (time.strftime("%Y-%m-%d %H:%M:%S"), ", ".join(quarantined))
                )
        return quarantined


# ------------------------------------------------------------------ selftest


def selftest():
    tmp = tempfile.mkdtemp(prefix="kernistd-selftest-")
    ok = True

    def chk(name, cond):
        nonlocal ok
        print(("  ok   " if cond else "  FAIL ") + name)
        ok = ok and bool(cond)

    st = State(tmp).init()
    chk("init creates state tree", os.path.isdir(st.p("modules")))
    # On a stock box the mount layer exists but nothing else does, so the mode
    # is "single" (ADR-008). "userspace" is now a layer name, not a mode.
    chk(
        "default mode is single (mount only)",
        st.backend_get() == "single" and st.backends_desc()["active"] == ["mount"],
    )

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

    # `backend set` now records that a layer's provider is present (ADR-008), so
    # it returns the composed *mode*, not the name you passed. Adding the grants
    # layer to a stock box gives grants+mount = "partial".
    chk(
        "backend switch records a layer",
        st.backend_set("app_profile") == "partial"
        and st.backend_get() == "partial"
        and "grants" in st.backends_desc()["active"],
    )
    # `merged` clears every override and re-probes from the filesystem.
    chk(
        "backend merged resets overrides",
        st.backend_set("merged") == "single"
        and st.backends_desc()["active"] == ["mount"],
    )
    chk("bad backend refused", _raises(lambda: st.backend_set("nonsense")))

    chk("module remove", st.module_remove("demo2")["removed"])

    # ---- module ecosystem
    index = os.path.join(tmp, "index.json")
    with open(index, "w") as f:
        json.dump(
            {
                "modules": [
                    {
                        "id": "zipped",
                        "name": "Zipped",
                        "version": "9.9",
                        "versionCode": 99,
                        "zipUrl": "file://" + zpath,
                        "sha256": store.sha256_file(zpath),
                    },
                    {
                        "id": "brandnew",
                        "name": "Brand New",
                        "version": "1.0",
                        "versionCode": 1,
                        "zipUrl": "file://" + zpath,
                    },
                ]
            },
            f,
        )
    st.repo_add("test", "file://" + index)
    chk("repo registered", len(st.repos()) == 1)
    refreshed = st.repo_refresh()
    chk("repo refresh lists entries", len(refreshed["available"]) == 2)
    chk(
        "update detected for installed zipped",
        any(u["id"] == "zipped" for u in refreshed["updates"]),
    )
    chk(
        "not-installed flagged", any(not a["installed"] for a in refreshed["available"])
    )

    # install from a URL with checksum
    r = st.module_install_url("file://" + zpath, sha256=store.sha256_file(zpath))
    chk("install from url", r["id"] == "zipped")
    chk(
        "download cache cleaned",
        not any(f.startswith("download-") for f in os.listdir(st.p("cache"))),
    )

    # update-all
    up = st.module_update_all(dry_run=True)
    chk("update-all dry run reports", isinstance(up["updated"], list))

    # bootloop protection
    chk("boot counter", st.boot()["boot_count"] >= 1)
    st.boot_good()
    chk("boot good resets", st.boot()["boot_count"] == 1)
    boots = [st.boot() for _ in range(3)]
    chk("guard trips after limit", any(b.get("tripped") for b in boots))
    chk("quarantine disables recent", any(b.get("quarantined") for b in boots))
    chk(
        "quarantined module disabled",
        any(m["enabled"] is False for m in st.module_list()),
    )
    # a clean boot afterwards must recover
    st.boot_good()
    chk("recovery after quarantine", st.boot()["boot_count"] == 1)

    shutil.rmtree(tmp, ignore_errors=True)
    print("selftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def _raises(fn):
    try:
        fn()
        return False
    except SystemExit:
        return True


def _loader_device():
    """This device as loader_plan() wants it, read defensively.

    Every field may be unknown: a kernel release that cannot be read is "",
    which the planner reports as None rather than guessing a range. The
    bootloader state comes from ro.boot.verifiedbootstate when it exists --
    "orange"/"yellow" mean unlocked -- and stays None when nothing says.
    """
    try:
        kernel = os.uname().release
    except (AttributeError, OSError):
        kernel = ""
    prop = lambda k: engines._prop("", k)
    state = prop("ro.boot.verifiedbootstate")
    unlocked = (
        True if state in ("orange", "yellow") else False if state == "green" else None
    )
    return {
        "kernel": kernel,
        "patch": prop("ro.build.version.security_patch"),
        "soc": prop("ro.board.platform") or prop("ro.hardware"),
        "unlocked": unlocked,
    }


# ------------------------------------------------------------------ cli


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="kernistd",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--root", default=DEFAULT_ROOT, help="state dir (default %(default)s)"
    )
    # The boot hook (patch/kernist-patch.py, BootImage.kt) runs exactly this.
    # It must exist, or the hook fails silently into early.log every boot.
    ap.add_argument("--daemon", action="store_true", help="run the supervisor loop")
    ap.add_argument(
        "--early-boot",
        dest="early_boot",
        action="store_true",
        help="with --daemon: label the log entry as pre-zygote",
    )
    sub = ap.add_subparsers(dest="cmd")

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
    sub.add_parser("backends")

    # The three vendored upstream daemons (ADR-009). `daemons` reports what is
    # installed/running; `start` brings the stack up.
    sub.add_parser("daemons")
    srt = sub.add_parser("start")
    srt.add_argument("action", nargs="?", choices=["all", "grants", "kernel", "mount"])
    srt.add_argument("--dry-run", dest="dry_run", action="store_true")

    m = sub.add_parser("module")
    m.add_argument("action", choices=["install", "list", "enable", "disable", "remove"])
    m.add_argument("arg", nargs="?")

    mi = sub.add_parser("migrate")
    mi.add_argument("flavour", choices=["magisk", "ksu", "ap"])
    mi.add_argument("--from", dest="src", required=True)

    rp = sub.add_parser("repo")
    rp.add_argument("action", choices=["list", "add", "remove", "refresh"])
    rp.add_argument("name", nargs="?")
    rp.add_argument("--url")

    st_ = sub.add_parser("store")
    st_.add_argument("action", choices=["install", "updates", "update-all", "search"])
    st_.add_argument("arg", nargs="?")
    st_.add_argument("--sha256")
    st_.add_argument("--dry-run", action="store_true")

    bp = sub.add_parser("boot")
    bp.add_argument("action", choices=["start", "good", "status"])
    bp.add_argument("--limit", type=int, default=3)

    sub.add_parser("caps")
    sub.add_parser("health")

    ev = sub.add_parser("events")
    ev.add_argument("--limit", type=int, default=50)
    ev.add_argument("--kind")

    # ADR-010: the things no single upstream has, now that there is one layer.
    sk = sub.add_parser("superkey")
    sk.add_argument("action", choices=["info", "sign", "verify", "rotate"])
    sk.add_argument("--body")
    sk.add_argument("--signature")

    hd = sub.add_parser("hide")
    hd.add_argument("action", choices=["status", "profile", "deny", "allow", "list"])
    hd.add_argument("arg", nargs="?")

    it = sub.add_parser("integrity")
    it.add_argument("action", nargs="?", default="status", choices=["status", "levels"])

    gm = sub.add_parser("gaming")
    gm.add_argument("action", nargs="?", default="status", choices=["status", "set"])
    gm.add_argument("arg", nargs="?")

    cl = sub.add_parser("clock")
    cl.add_argument("action", nargs="?", default="status", choices=["status", "set"])
    cl.add_argument("arg", nargs="?")
    cl.add_argument("min_mhz", nargs="?", type=int)
    cl.add_argument("max_mhz", nargs="?", type=int)

    tw = sub.add_parser("tweaks")
    tw.add_argument("action", nargs="?", default="status", choices=["status", "set"])
    tw.add_argument("arg", nargs="?")
    tw.add_argument("value", nargs="?")

    gm = sub.add_parser("game-mode")
    gm.add_argument("action", nargs="?", default="status", choices=["status", "apply"])

    rt = sub.add_parser("root")
    rt.add_argument(
        "action",
        nargs="?",
        default="status",
        choices=["status", "presets", "set", "compat", "kernel"],
    )
    rt.add_argument("arg", nargs="?")
    rt.add_argument("flags", nargs="*")

    sub.add_parser("toolkit")

    # What a root loader sees when it probes for a manager: the identity block
    # that lets Shark / GhostLock-style tools accept kernist like KernelSU.
    mgp = sub.add_parser("manager")
    mgp.add_argument(
        "action", nargs="?", default="identity", choices=["identity", "compat"]
    )
    mgp.add_argument("arg", nargs="?")

    rmb = sub.add_parser("rom")
    rmb.add_argument(
        "action",
        nargs="?",
        default="device",
        choices=["device", "bases", "plan", "build", "advanced"],
    )
    rmb.add_argument("arg", nargs="?")
    rmb.add_argument("--out", dest="out")
    rmb.add_argument(
        "--set",
        dest="sets",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="advanced setting override, repeatable (see `rom advanced`)",
    )

    kbm = sub.add_parser("kernel-build")
    kbm.add_argument(
        "action",
        nargs="?",
        default="plan",
        choices=["sources", "plan", "build", "advanced"],
    )
    kbm.add_argument("arg", nargs="?")
    kbm.add_argument("--out", dest="out")
    kbm.add_argument("--defconfig", dest="defconfig")
    kbm.add_argument(
        "--set",
        dest="sets",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="advanced setting override, repeatable (see `kernel-build advanced`)",
    )

    idp = sub.add_parser("identity")
    idp.add_argument(
        "action",
        choices=["status", "profiles", "set", "audit"],
        default="status",
        nargs="?",
    )
    idp.add_argument("arg", nargs="?")

    sub.add_parser("ecosystem")

    ldp = sub.add_parser("loader")
    ldp.add_argument(
        "action", choices=["status", "methods", "compat"], default="status", nargs="?"
    )
    ldp.add_argument("arg", nargs="?")

    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        return selftest()
    if a.daemon:
        # The boot hook runs `kernistd --daemon --early-boot`; keep this branch
        # ahead of _run() so a daemon start never needs a subcommand.
        return _daemon(a)
    if a.cmd is None:
        ap.error("a command is required (or use --daemon)")

    try:
        return _run(ap, a)
    except (store.ModuleArchiveError, ValueError, OSError) as e:
        # The manager reads the exit code, so a refusal must not look like success.
        sys.stderr.write("error: %s\n" % e)
        return 2


def _parse_sets(pairs, ap):
    """Turn repeated --set KEY=VALUE flags into a dict, rejecting bad ones."""
    out = {}
    for item in pairs or []:
        if "=" not in item:
            ap.error("--set needs KEY=VALUE, got %r" % item)
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _run(ap, a):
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
    elif a.cmd == "backends":
        desc = st.backends_desc()
        desc["summary"] = backends.summary(desc)
        print(json.dumps(desc, indent=2))
    elif a.cmd == "daemons":
        # The three vendored upstream daemons, as they really are on this box.
        obs = supervisor.status(root=st.root)
        obs["note"] = (
            "installed and running are different facts: an installed daemon that "
            "is not up enforces nothing"
        )
        print(json.dumps(obs, indent=2))
    elif a.cmd == "start":
        which = a.action
        if which in (None, "all"):
            results = supervisor.start_all(root=st.root, dry_run=a.dry_run)
        elif which in supervisor.DAEMONS:
            results = [supervisor.start(which, root=st.root, dry_run=a.dry_run)]
        else:
            raise SystemExit(
                "start expects one of: all, %s" % ", ".join(supervisor.DAEMONS)
            )
        print(json.dumps({"started": results}, indent=2))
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
    elif a.cmd == "repo":
        if a.action == "list":
            print(json.dumps(st.repos(), indent=2))
        elif a.action == "add":
            if not a.name or not a.url:
                ap.error("repo add needs NAME and --url URL")
            print(json.dumps(st.repo_add(a.name, a.url), indent=2))
        elif a.action == "remove":
            print(json.dumps(st.repo_remove(a.name), indent=2))
        elif a.action == "refresh":
            print(json.dumps(st.repo_refresh(), indent=2))
    elif a.cmd == "store":
        if a.action == "install":
            print(json.dumps(st.module_install_url(a.arg, a.sha256), indent=2))
        elif a.action == "updates":
            r = st.repo_refresh()
            print(
                json.dumps({"updates": r["updates"], "errors": r["errors"]}, indent=2)
            )
        elif a.action == "update-all":
            print(json.dumps(st.module_update_all(a.dry_run), indent=2))
        elif a.action == "search":
            r = st.repo_refresh()
            q = (a.arg or "").lower()
            hits = [
                e
                for e in r["available"]
                if q in e["id"].lower()
                or q in e["name"].lower()
                or q in (e.get("description") or "").lower()
            ]
            print(json.dumps(hits, indent=2))
    elif a.cmd == "boot":
        if a.action == "start":
            print(json.dumps(st.boot(), indent=2))
        elif a.action == "good":
            print(json.dumps(st.boot_good(), indent=2))
        else:
            g = st._guard()
            print(
                json.dumps(
                    {
                        "boot_count": g._read_int(g.count_path),
                        "limit": g.limit,
                        "last_good_boot": g.last_good(),
                        "should_quarantine": g.should_quarantine(),
                    },
                    indent=2,
                )
            )
    elif a.cmd == "caps":
        # Capabilities follow the *layers that are actually enforced*, not the
        # mode string. The old code branched on the single backend name, which
        # after the merge made `single` claim `grant: true` while only an
        # unenforced mount layer existed -- a capability the device did not have.
        desc = st.backends_desc()
        L = desc["layers"]

        def live(name):
            return bool(L.get(name, {}).get("enforced"))

        caps = {
            # grants layer = per-app uid/gid/SELinux policy at the syscall edge
            "grant": live("grants"),
            "profile": live("grants"),
            "hide": live("grants"),
            # kernel layer = loadable kernel modules on a patched/LKM kernel
            "kpm": live("kernel"),
            "ephemeral_key": live("kernel"),
            # zygote hook is ours and needs the mount layer to place the shim
            "zygote_hook": live("mount"),
        }
        print(json.dumps(caps, indent=2))
    elif a.cmd == "health":
        print(
            json.dumps(
                {
                    "status": "ok",
                    "root": st.root,
                    "backend": st.backend_get(),
                    "modules": len(st.module_list()) if os.path.exists(st.db()) else 0,
                    "grants": len(st.grants()) if os.path.exists(st.db()) else 0,
                    "repos": len(st.repos()),
                },
                indent=2,
            )
        )
    elif a.cmd == "events":
        print(json.dumps(st.events(limit=a.limit, kind=a.kind), indent=2))
    elif a.cmd == "superkey":
        if a.action == "info":
            print(json.dumps({"info": st.superkey().info()}, indent=2))
        elif a.action == "rotate":
            print(json.dumps(st.superkey_rotate(), indent=2))
        elif a.action == "sign":
            if a.body is None:
                ap.error("superkey sign needs --body")
            print(json.dumps(st.superkey_sign(a.body), indent=2))
        else:
            if a.body is None or a.signature is None:
                ap.error("superkey verify needs --body and --signature")
            print(json.dumps(st.superkey_verify(a.body, a.signature), indent=2))
    elif a.cmd == "hide":
        if a.action == "status":
            print(
                json.dumps(
                    {
                        "profile": st.hide_profile(),
                        "denied": sorted(st.denied()),
                        "plan": engines.hide_plan(st.hide_profile(), st.denied()),
                    },
                    indent=2,
                )
            )
        elif a.action == "profile":
            if not a.arg:
                ap.error(
                    "hide profile needs a name: %s"
                    % ", ".join(sorted(engines.HIDE_PROFILES))
                )
            print(json.dumps(st.set_hide_profile(a.arg), indent=2))
        elif a.action == "deny":
            if not a.arg:
                ap.error("hide deny needs a package")
            print(json.dumps(st.deny(a.arg, True), indent=2))
        elif a.action == "allow":
            if not a.arg:
                ap.error("hide allow needs a package")
            print(json.dumps(st.deny(a.arg, False), indent=2))
        else:
            print(json.dumps(sorted(st.denied()), indent=2))
    elif a.cmd == "integrity":
        if a.action == "levels":
            print(
                json.dumps(
                    {
                        "levels": engines.INTEGRITY_LEVELS,
                        "bootloader": engines.BOOTLOADER_CHECKS,
                    },
                    indent=2,
                )
            )
        else:
            print(
                json.dumps(
                    engines.integrity_plan(st.hide_profile(), st.denied()), indent=2
                )
            )
    elif a.cmd == "gaming":
        if a.action == "set":
            if not a.arg:
                ap.error(
                    "gaming set needs a profile: %s"
                    % ", ".join(sorted(engines.GAMING_PROFILES))
                )
            print(json.dumps(st.set_gaming_profile(a.arg), indent=2))
        else:
            print(json.dumps(engines.gaming_plan(st.gaming_profile()), indent=2))
    elif a.cmd == "clock":
        if a.action == "set":
            if not a.arg or a.min_mhz is None or a.max_mhz is None:
                ap.error("clock set needs <governor> <min_mhz> <max_mhz>")
            print(json.dumps(st.set_clock(a.arg, a.min_mhz, a.max_mhz), indent=2))
        else:
            print(json.dumps(st.clock_plan(), indent=2))
    elif a.cmd == "tweaks":
        if a.action == "set":
            if not a.arg or a.value is None:
                ap.error("tweaks set needs <key> <value>")
            try:
                print(json.dumps(engines.set_tweak(a.arg, a.value), indent=2))
            except (ValueError, OSError) as e:
                ap.error(str(e))
        else:
            print(json.dumps(engines.tweak_plan(), indent=2))
    elif a.cmd == "game-mode":
        if a.action == "apply":
            print(json.dumps(engines.apply_game_mode(), indent=2))
        else:
            print(json.dumps(engines.game_mode_plan(), indent=2))
    elif a.cmd == "identity":
        if a.action in (None, "status"):
            print(json.dumps(st.identity_status(), indent=2))
        elif a.action == "audit":
            # Audit only: facts in, verdict out, no persona in the way.
            facts = engines.identity_facts_host()
            print(json.dumps(engines.identity_probe(facts), indent=2))
        elif a.action == "profiles":
            print(
                json.dumps(
                    {
                        "default": engines.DEFAULT_IDENTITY,
                        "active": st.identity(),
                        "profiles": {
                            k: {
                                "label": v["label"],
                                "summary": v["summary"],
                                "covers": len(v["covers"]),
                                "of": len(engines.IDENTITY_VECTORS),
                            }
                            for k, v in engines.IDENTITIES.items()
                        },
                        "vectors": dict(engines.IDENTITY_VECTORS),
                        "packages": engines.MANAGER_PACKAGES,
                    },
                    indent=2,
                )
            )
        else:
            if not a.arg:
                ap.error(
                    "identity set needs a name: %s"
                    % ", ".join(sorted(engines.IDENTITIES))
                )
            print(json.dumps(st.set_identity(a.arg), indent=2))
    elif a.cmd == "loader":
        if a.action == "methods":
            print(
                json.dumps(
                    {
                        "temporary": engines.TEMPORARY_ROOT,
                        "boot_image": engines.BOOT_IMAGE_PATHS,
                    },
                    indent=2,
                )
            )
        elif a.action == "compat":
            if not a.arg:
                ap.error(
                    "loader compat needs a method: %s" % ", ".join(engines.ROOT_PATHS)
                )
            plan = engines.loader_plan(**_loader_device())
            row = next((r for r in plan["plan"] if r["method"] == a.arg), None)
            if row is None:
                ap.error(
                    "unknown method %r (have: %s)"
                    % (a.arg, ", ".join(engines.ROOT_PATHS))
                )
            print(json.dumps(row, indent=2))
        else:
            dev = _loader_device()
            plan = engines.loader_plan(**dev)
            facts = {
                "bootloader": "locked"
                if dev["unlocked"] is False
                else "unlocked"
                if dev["unlocked"]
                else None,
                "selinux": engines.identity_facts_host().get("selinux"),
                "su": bool(engines.identity_facts_host().get("su_paths")),
                "manager": bool(engines.identity_facts_host().get("managers")),
            }
            print(
                json.dumps(
                    {
                        "device": plan["device"],
                        "plan": plan["plan"],
                        "best": plan["best"],
                        "score": engines.root_score(facts),
                    },
                    indent=2,
                )
            )
    elif a.cmd == "root":
        if a.action == "presets":
            print(
                json.dumps(
                    {
                        "default": st.root_preset(),
                        "presets": {
                            k: engines.root_preset_plan(k)
                            for k in sorted(engines.ROOT_PRESETS)
                        },
                    },
                    indent=2,
                )
            )
        elif a.action == "set":
            if not a.arg:
                ap.error(
                    "root set needs a preset: %s"
                    % ", ".join(sorted(engines.ROOT_PRESETS))
                )
            try:
                print(json.dumps(st.set_root_preset(a.arg), indent=2))
            except ValueError as e:
                ap.error(str(e))
        elif a.action == "compat":
            print(json.dumps(engines.device_compat_plan(st.backend_get()), indent=2))
        elif a.action == "kernel":
            if a.flags:
                try:
                    print(json.dumps(st.set_kernel_flags(a.flags), indent=2))
                except ValueError as e:
                    ap.error(str(e))
            else:
                print(json.dumps(engines.kernel_plan(st.kernel_flags()), indent=2))
        else:
            print(json.dumps(st.root_status(), indent=2))
    elif a.cmd == "toolkit":
        print(json.dumps(engines.toolkit_plan(), indent=2))
    elif a.cmd == "manager":
        if a.action == "compat":
            # Is a given manager package one a kernist-aware loader accepts?
            pkg = a.arg or engines.MANAGER_IDENTITY["package"]
            known = engines.MANAGER_IDENTITY["compatible_packages"]
            print(
                json.dumps(
                    {
                        "package": pkg,
                        "compatible": pkg in known,
                        "kernist_is_manager": pkg
                        == engines.MANAGER_IDENTITY["package"],
                        "family": engines.MANAGER_IDENTITY["family"],
                    },
                    indent=2,
                )
            )
        else:
            print(json.dumps(engines.MANAGER_IDENTITY, indent=2))
    elif a.cmd == "ecosystem":
        print(json.dumps(engines.module_spec(), indent=2))
    elif a.cmd == "rom":
        if a.action == "device":
            print(json.dumps(engines.device_snapshot(), indent=2))
        elif a.action == "bases":
            print(json.dumps(engines.ROM_BASES, indent=2))
        elif a.action == "advanced":
            print(json.dumps(engines.ADVANCED_SETTINGS, indent=2))
        elif a.action == "build":
            if not a.arg:
                ap.error(
                    "rom build needs a base: %s" % ", ".join(sorted(engines.ROM_BASES))
                )
            try:
                print(
                    json.dumps(
                        st.rom_build(a.arg, a.out, _parse_sets(a.sets, ap)), indent=2
                    )
                )
            except ValueError as e:
                ap.error(str(e))
        else:
            if not a.arg:
                ap.error(
                    "rom plan needs a base: %s" % ", ".join(sorted(engines.ROM_BASES))
                )
            try:
                print(
                    json.dumps(
                        engines.rom_plan(a.arg, {"advanced": _parse_sets(a.sets, ap)}),
                        indent=2,
                    )
                )
            except ValueError as e:
                ap.error(str(e))
    elif a.cmd == "kernel-build":
        if a.action == "sources":
            print(json.dumps(engines.KERNEL_SOURCES, indent=2))
        elif a.action == "advanced":
            print(json.dumps(engines.ADVANCED_SETTINGS, indent=2))
        elif a.action == "build":
            src = a.arg or "stock"
            try:
                print(
                    json.dumps(
                        st.kernel_build(
                            src, a.out, a.defconfig, _parse_sets(a.sets, ap)
                        ),
                        indent=2,
                    )
                )
            except ValueError as e:
                ap.error(str(e))
        else:
            try:
                print(
                    json.dumps(
                        engines.kernel_build_plan(
                            a.arg or "stock",
                            defconfig=a.defconfig,
                            flags={"advanced": _parse_sets(a.sets, ap)},
                        ),
                        indent=2,
                    )
                )
            except ValueError as e:
                ap.error(str(e))
    return 0


if __name__ == "__main__":
    sys.exit(main())
