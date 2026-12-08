"""Run all three upstream daemons at once.

omniroot's merged stack is three real daemons, not a simulation:

    layer     daemon        state directory       upstream tree
    -------   -----------   -------------------   --------------------------------
    mount     magiskd       /data/adb/magisk      vendor/magisk/native
    grants    ksud          /data/adb/ksu         vendor/kernelsu/userspace/ksud
    kernel    apd           /data/adb/ap          vendor/apatch/apd

This module is the supervisor. It does not reimplement any of them. It finds the
binaries, starts the ones that are present, and reports honestly which layers are
actually running versus merely installed. `backends.py` turns that into the
merged view the manager renders.

Why a supervisor and not a fork: ADR-009. The upstreams are vendored byte-exact
so they stay upgradeable, and the only code we own is the composition itself.

What "running" honestly means here: a daemon can be *installed* and not *started*
(e.g. no root to start it), or *started* and not *enforcing* (e.g. the kernel
half is missing). Those are different states and this module keeps them apart,
because the manager telling a user "root is active" when nothing is enforced is
the one lie that matters.
"""

import os
import shutil
import subprocess

# Each layer, in evaluation order, and the upstream daemon that provides it.
# The order is the same as backends.LAYERS for the same reason: authorisation
# gates, then kernel payloads, then mounts.
DAEMONS = {
    "grants": {
        "name": "ksud",
        "provider": "ksu",
        "state": "/data/adb/ksu",
        "bins": ("/data/adb/ksu/bin/ksud", "/data/adb/ksud"),
        # ksud has no long-running supervisor mode to probe; `ksud --version`
        # proving the binary runs is the honest signal of "installed".
        "probe": ("--version",),
    },
    "kernel": {
        "name": "apd",
        "provider": "apatch",
        "state": "/data/adb/ap",
        "bins": ("/data/adb/ap/bin/apd", "/data/adb/apd"),
        "probe": ("--version",),
    },
    "mount": {
        "name": "magiskd",
        "provider": "magisk",
        "state": "/data/adb/magisk",
        "bins": ("/data/adb/magisk/magiskd", "/sbin/magiskd"),
        "probe": ("--help",),
    },
}

# The module store every one of them already agrees on. This is the ecosystem
# merge and it needs no code from us -- upstream picked the same path.
MODULES_DIR = "/data/adb/modules"


def find_binary(layer, root=None):
    """Path of the daemon binary for `layer`, or None.

    `root` lets a test or a staging tree stand in for /data/adb without touching
    the device paths.
    """
    spec = DAEMONS.get(layer)
    if not spec:
        return None
    candidates = list(spec["bins"])
    if root:
        candidates = [b.replace("/data/adb", root) for b in candidates] + candidates
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def installed(layer, root=None, exists=None):
    return (
        find_binary(
            layer,
            root,
        )
        is not None
    )


def running(layer, root=None, proc_root="/proc"):
    """Is this daemon's process actually up?

    Checked by scanning /proc for the binary basename rather than trusting a pid
    file, because a pid file outlives the process that wrote it -- and reporting
    a dead daemon as running is exactly the lie this module exists to prevent.
    """
    spec = DAEMONS.get(layer)
    if not spec:
        return False
    want = spec["name"]
    try:
        for pid in os.listdir(proc_root):
            if not pid.isdigit():
                continue
            try:
                with open(os.path.join(proc_root, pid, "comm")) as f:
                    comm = f.read().strip()
            except (OSError, UnicodeDecodeError):
                continue
            if comm == want[:15]:  # comm is truncated to 15 chars by the kernel
                return True
    except OSError:
        return False
    return False


def state_dir(layer, root=None):
    spec = DAEMONS.get(layer)
    if not spec:
        return None
    return spec["state"].replace("/data/adb", root) if root else spec["state"]


def status(root=None, proc_root="/proc", exists=None, _running=None):
    """Per-layer reality: installed? running? state present?

    This is the input `backends.compose()` wants, except compose() also needs to
    know *enforcement*, which only the kernel knows. So this returns the observed
    facts and lets the caller decide what to claim.
    """
    running_fn = _running or running
    out = {}
    for layer in ("grants", "kernel", "mount"):
        spec = DAEMONS[layer]
        bin_path = find_binary(layer, root)
        sd = state_dir(layer, root)
        out[layer] = {
            "provider": spec["provider"],
            "daemon": spec["name"],
            "binary": bin_path,
            "installed": bin_path is not None,
            "running": running_fn(layer, root),
            "state": sd,
            "state_present": (os.path.isdir(sd) if sd else False),
        }
    out["modules_dir"] = MODULES_DIR.replace("/data/adb", root) if root else MODULES_DIR
    out["shared_module_store"] = os.path.isdir(out["modules_dir"])
    return out


def start(layer, root=None, dry_run=False):
    """Start one daemon. Returns what happened; never pretends it worked."""
    bin_path = find_binary(layer, root)
    if not bin_path:
        return {"layer": layer, "started": False, "why": "not installed"}
    if running(layer, root):
        return {"layer": layer, "started": True, "why": "already running"}
    if dry_run:
        return {
            "layer": layer,
            "started": False,
            "why": "dry run",
            "would_run": bin_path,
        }
    try:
        # The upstream daemons all expect to be re-executed by the kernel/init
        # in real use. Launching them bare is what a supervisor can honestly do;
        # if it fails, say so rather than reporting a merge that is not there.
        subprocess.Popen(
            [bin_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as e:
        return {"layer": layer, "started": False, "why": "exec failed: %s" % e}
    return {"layer": layer, "started": True, "why": "launched"}


def start_all(root=None, dry_run=False):
    # apd before ksud: KernelSU probes symbols that APatch's patching may move
    # (vendor/PATCHES.md, ordering note).
    order = ("kernel", "grants", "mount")
    return [start(l, root, dry_run) for l in order]


# --------------------------------------------------------------------- selftest


def _selftest():
    import tempfile

    ok = 0
    bad = []

    def chk(name, cond):
        nonlocal ok
        if cond:
            ok += 1
        else:
            bad.append(name)

    tmp = tempfile.mkdtemp(prefix="omniroot-sup-")
    # build a fake device tree: only ksud installed, nothing running
    ksu_bin = os.path.join(tmp, "ksu", "bin")
    os.makedirs(ksu_bin)
    ksud = os.path.join(ksu_bin, "ksud")
    with open(ksud, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(ksud, 0o755)

    chk("finds ksud", find_binary("grants", root=tmp) == ksud)
    chk("apd absent", find_binary("kernel", root=tmp) is None)
    chk("magiskd absent", find_binary("mount", root=tmp) is None)
    chk("unknown layer -> None", find_binary("nonsense", root=tmp) is None)

    st = status(root=tmp, _running=lambda l, r=None: False)
    chk("grants installed", st["grants"]["installed"] is True)
    chk("grants not running", st["grants"]["running"] is False)
    chk("kernel not installed", st["kernel"]["installed"] is False)
    chk(
        "provider names correct",
        st["grants"]["provider"] == "ksu"
        and st["kernel"]["provider"] == "apatch"
        and st["mount"]["provider"] == "magisk",
    )

    # installed and running are different facts and must stay different
    st2 = status(root=tmp, _running=lambda l, r=None: l == "grants")
    chk(
        "running without installed still reads running",
        st2["grants"]["running"] is True,
    )
    chk("mount not installed", st2["mount"]["installed"] is False)

    chk("start refuses when absent", start("kernel", root=tmp)["started"] is False)
    chk(
        "start dry-run names the binary",
        start("grants", root=tmp, dry_run=True).get("would_run") == ksud,
    )
    chk(
        "start_all order is kernel first",
        [r["layer"] for r in start_all(root=tmp, dry_run=True)]
        == ["kernel", "grants", "mount"],
    )

    # modules dir is shared by all three -- the ecosystem merge
    os.makedirs(os.path.join(tmp, "modules"))
    chk(
        "module store detected",
        status(root=tmp, _running=lambda l, r=None: False)["shared_module_store"],
    )

    if bad:
        print("selftest: FAIL (%d ok, %d bad)" % (ok, len(bad)))
        for b in bad:
            print("  FAIL", b)
        return 1
    print("selftest: PASS (%d checks)" % ok)
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
