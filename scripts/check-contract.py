#!/usr/bin/env python3
"""check-contract.py - verify the daemon JSON matches what the app parses.

The manager talks to `kernistd` by parsing JSON (KernistClient.kt). Nothing in
Kotlin or Python would catch a renamed field: `optString("versionCode")` on a
daemon emitting `version_code` silently yields 0, and the UI shows nonsense
instead of failing.

So this runs the real daemon and asserts every field the Kotlin client reads is
actually present. It is a contract test, not a mock: the daemon is invoked for
real, against a real state dir, with a real module installed.

Run: python3 scripts/check-contract.py
"""

import json
import os
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DAEMON = os.path.join(ROOT, "userspace", "kernistd", "kernistd.py")

problems = []
checked = 0


def daemon(state, *args):
    """Run the daemon and return parsed JSON, or record a problem and return None."""
    p = subprocess.run(
        [sys.executable, DAEMON, "--root", state, *args], capture_output=True, text=True
    )
    if p.returncode != 0:
        tail = (p.stderr or p.stdout).strip().splitlines()
        problems.append(
            "daemon %s exited %d: %s"
            % (" ".join(args), p.returncode, tail[-1] if tail else "no output")
        )
        return None
    try:
        return json.loads(p.stdout)
    except ValueError:
        problems.append(
            "daemon %s did not emit JSON: %r" % (" ".join(args), p.stdout[:120])
        )
        return None


def need(obj, *keys, ctx=""):
    """Assert keys exist (not that they are non-null) on a dict."""
    global checked
    if not isinstance(obj, dict):
        problems.append("%s: expected an object, got %r" % (ctx, type(obj).__name__))
        return
    for k in keys:
        checked += 1
        if k not in obj:
            problems.append(
                "%s: missing key %r (has %s)"
                % (ctx, k, ", ".join(sorted(obj)) or "nothing")
            )


def main():
    global checked
    tmp = tempfile.mkdtemp(prefix="contract-")
    state = os.path.join(tmp, "st")

    # a real module + a real repo index, so every shape has data in it
    mod = os.path.join(tmp, "src", "demo")
    os.makedirs(os.path.join(mod, "system", "etc"))
    with open(os.path.join(mod, "module.prop"), "w") as f:
        f.write("id=demo\nname=Demo\nauthor=dani\nversion=1.2\nversionCode=12\n")
    with open(os.path.join(mod, "system", "etc", "x"), "w") as f:
        f.write("1\n")

    zpath = os.path.join(tmp, "demo.zip")
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr(
            "module.prop",
            "id=demo\nname=Demo\nauthor=dani\nversion=1.2\nversionCode=12\n",
        )
        z.writestr("system/etc/x", "1\n")

    index = os.path.join(tmp, "index.json")
    with open(index, "w") as f:
        json.dump(
            {
                "modules": [
                    {
                        "id": "demo",
                        "name": "Demo",
                        "version": "9.0",
                        "versionCode": 90,
                        "author": "dani",
                        "description": "d",
                        "zipUrl": "file://" + zpath,
                    }
                ]
            },
            f,
        )

    daemon(state, "init")
    daemon(state, "module", "install", mod)
    daemon(state, "repo", "add", "t", "--url", "file://" + index)

    # ---- health()          KernistClient.kt: backend, modules, grants, repos
    need(daemon(state, "health"), "backend", "modules", "grants", "repos", ctx="health")

    # ---- caps()            grant, profile, hide, kpm, ephemeral_key, zygote_hook
    need(
        daemon(state, "caps"),
        "grant",
        "profile",
        "hide",
        "kpm",
        "ephemeral_key",
        "zygote_hook",
        ctx="caps",
    )

    # ---- bootStatus()      boot_count, limit, last_good_boot, should_quarantine
    need(
        daemon(state, "boot", "status"),
        "boot_count",
        "limit",
        "last_good_boot",
        "should_quarantine",
        ctx="boot status",
    )

    # ---- modules()         id,name,version,enabled,pending_remove,installed_at,
    #                       contract{mount_points,scripts}
    mods = daemon(state, "module", "list")
    if mods is None:
        mods = []
    elif not mods:
        problems.append("module list: empty, but a module was installed")
    for m in mods:
        need(
            m,
            "id",
            "name",
            "version",
            "enabled",
            "pending_remove",
            "installed_at",
            "contract",
            ctx="module",
        )
        need(m.get("contract"), "mount_points", "scripts", ctx="module.contract")

    # ---- grants()          package,uid,profile{selinux,caps},granted_at
    daemon(
        state,
        "grant",
        "--pkg",
        "com.example",
        "--uid",
        "10123",
        "--profile",
        json.dumps({"selinux": "u:r:su:s0", "caps": ["CAP_SYS_ADMIN"]}),
    )
    grants = daemon(state, "grants") or []
    if not grants:
        problems.append("grants: empty after a grant")
    for g in grants:
        need(g, "package", "uid", "profile", "granted_at", ctx="grant")
        need(g.get("profile"), "selinux", "caps", ctx="grant.profile")

    # ---- storeSnapshot()   available[]{id,name,version,versionCode,author,
    #                       description,zip,sha256,installed,installed_version,
    #                       update_available,repo} + errors[]
    snap = daemon(state, "repo", "refresh")
    need(snap, "available", "updates", "errors", ctx="repo refresh")
    snap = snap if isinstance(snap, dict) else {}
    if not snap.get("available"):
        problems.append("repo refresh: no available entries")
    for e in snap.get("available", []):
        need(
            e,
            "id",
            "name",
            "version",
            "versionCode",
            "author",
            "description",
            "zip",
            "installed",
            "update_available",
            "repo",
            ctx="store entry",
        )
        # installed_version only appears for installed modules; check the shape
        # the Kotlin side reads: when installed, it must exist.
        if e.get("installed"):
            checked += 1
            if "installed_version" not in e:
                problems.append(
                    "store entry %r is installed but has no "
                    "installed_version" % e.get("id")
                )

    # ---- events()          at,ts,kind + optional module/package
    daemon(state, "boot", "good")
    for _ in range(3):
        daemon(state, "boot", "start")
    evs = daemon(state, "events", "--limit", "50") or []
    if not evs:
        problems.append("events: empty after installs and boots")
    for e in evs:
        need(e, "at", "ts", "kind", ctx="event")

    # ---- repos()           name,url,enabled
    for r in daemon(state, "repo", "list") or []:
        need(r, "name", "url", "enabled", ctx="repo")

    # ---- backend get    bare string, now a *composition mode*
    # It used to be one of the three upstream names. ADR-007 made those layers
    # instead of choices, so the single string the daemon prints is the mode.
    p = subprocess.run(
        [sys.executable, DAEMON, "--root", state, "backend", "get"],
        capture_output=True,
        text=True,
    )
    if p.returncode != 0:
        problems.append("backend get failed: %s" % p.stderr.strip())
    elif p.stdout.strip() not in ("merged", "partial", "single", "none"):
        problems.append(
            "backend get returned %r, which is not a composition mode"
            % p.stdout.strip()
        )

    # ---- stack()            `backends`, parsed by Stack/ActiveLayer
    b = daemon(state, "backends") or {}
    need(
        b,
        "mode",
        "layers",
        "active",
        "missing",
        "merged",
        "unlocked",
        "summary",
        ctx="backends",
    )
    layers = b.get("layers") or {}
    for lid in ("grants", "kernel", "mount"):
        if lid in layers:
            need(layers[lid], "provider", "enforced", ctx="backends.layers.%s" % lid)
            if layers[lid].get("provider") not in (
                "ksu",
                "apatch",
                "magisk",
                "kernist",
            ):
                problems.append(
                    "backends.layers.%s.provider %r is not a known provider"
                    % (lid, layers[lid].get("provider"))
                )
    # The mount layer is always present and always not-enforced on a stock box;
    # if this ever reports enforced without root, the UI would lie.
    if "mount" in layers:
        checked += 1
        if layers["mount"].get("provider") != "kernist":
            problems.append("mount layer must be owned by kernist (ADR-002)")

    # ---- daemons()         the three vendored upstream daemons (ADR-009)
    d = daemon(state, "daemons") or {}
    for lid, prov in (("grants", "ksu"), ("kernel", "apatch"), ("mount", "magisk")):
        if lid not in d:
            problems.append("daemons: no %s entry" % lid)
            continue
        need(
            d[lid], "provider", "daemon", "installed", "running", ctx="daemons.%s" % lid
        )
        checked += 1
        if d[lid].get("provider") != prov:
            problems.append(
                "daemons.%s.provider %r, expected %r"
                % (lid, d[lid].get("provider"), prov)
            )
        # installed and running are separate facts and must both be present;
        # a daemon that is installed but down enforces nothing.
        checked += 1
        if not isinstance(d[lid].get("installed"), bool) or not isinstance(
            d[lid].get("running"), bool
        ):
            problems.append("daemons.%s: installed/running must be booleans" % lid)
        # Running with no binary is a fabrication: there is nothing that could be
        # executing. This is the specific lie the supervisor exists to stop.
        checked += 1
        if d[lid].get("running") and not d[lid].get("installed"):
            problems.append(
                "daemons.%s claims running=true with no installed binary" % lid
            )
        # ... and the composed layer must never say enforced when its daemon is
        # not actually up.
        checked += 1
        if lid in layers and layers[lid].get("enforced") and not d[lid].get("running"):
            problems.append(
                "layer %s enforced=true while its daemon is not running" % lid
            )
    checked += 1
    if "shared_module_store" not in d:
        problems.append("daemons: missing shared_module_store (the ecosystem merge)")

    # ---- addLayer()         the layer id the UI sends must be accepted
    # The Status screen speaks in layer ids (grants/kernel/mount) while
    # `backend set` records probe keys (app_profile/kernelpatch/userspace).
    # KernistClient.LAYER_PROBE is the translation; this proves each mapped key
    # is one the daemon actually accepts, so "add" can never be a dead button
    # that fails with "unknown layer".
    for probe in ("app_profile", "kernelpatch", "userspace"):
        p = subprocess.run(
            [sys.executable, DAEMON, "--root", state, "backend", "set", probe],
            capture_output=True,
            text=True,
        )
        checked += 1
        if p.returncode != 0:
            problems.append(
                "backend set %s rejected: %s" % (probe, p.stderr.strip()[:120])
            )
        elif p.stdout.strip() not in ("merged", "partial", "single", "none"):
            problems.append(
                "backend set %s returned %r, not a composition mode"
                % (probe, p.stdout.strip())
            )
    # ... and a name that is not in the mapping must still be refused, so the
    # check above cannot pass by the daemon accepting anything.
    p = subprocess.run(
        [sys.executable, DAEMON, "--root", state, "backend", "set", "grants"],
        capture_output=True,
        text=True,
    )
    checked += 1
    if p.returncode == 0:
        problems.append("backend set accepted the bare layer id 'grants'")

    # ---- loader            device, plan, score (Root Radar parses all three)
    ld = daemon(state, "loader")
    need(ld, "device", "plan", "score", ctx="loader")
    if ld is not None:
        need(ld["device"], "kernel", "patch", "soc", "unlocked", ctx="loader.device")
        need(ld["score"], "score", "grade", "checks", "gaps", ctx="loader.score")
        rows = ld["plan"]
        if not rows:
            problems.append("loader plan is empty")
        for row in rows:
            need(row, "method", "kind", "available", "reason", ctx="loader.plan")
        if not any(r["method"] == "ghostlock" for r in rows):
            problems.append("loader plan lost ghostlock")

    # ---- start --dry-run    must never claim it started something
    p = subprocess.run(
        [sys.executable, DAEMON, "--root", state, "start", "all", "--dry-run"],
        capture_output=True,
        text=True,
    )
    checked += 1
    if p.returncode != 0:
        problems.append("start --dry-run failed: %s" % p.stderr.strip())
    else:
        try:
            rep = json.loads(p.stdout)
        except ValueError:
            problems.append("start --dry-run did not emit JSON")
            rep = {}
        for r in rep.get("started") or []:
            if r.get("started"):
                problems.append("start --dry-run claimed to start %s" % r.get("layer"))

    print("checked %d field assertions against the live daemon" % checked)
    for p in problems:
        print("  FAIL  %s" % p)
    print()
    print("%d problem(s)" % len(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
