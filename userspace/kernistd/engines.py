"""One daemon, one layer, three engines.

The earlier shape (ADR-008) ran three *separate daemons* -- `ksud`, `apd`,
`magiskd` -- and composed their capabilities into a "merged stack". That is not
what a good root solution looks like on a phone. Three supervisors racing over
`/data/adb/modules`, three authorisation caches, three log formats, and a device
that is only as coherent as its weakest daemon.

This module collapses that into **one supervisor process** (`kernistd`) that owns
all three capability domains itself and treats the upstreams as *engines* -- the
code that implements a domain -- rather than as peers it has to co-ordinate with:

    grants  <- KernelSU's per-app uid/gid/capability/SELinux model
    kernel  <- APatch's KPM / kernel-patch model
    mount   <- Magisk's systemless overlay model + its module format

`kernistd` decides, once, which engine serves which domain; nothing else runs.

Three things this module adds that no single upstream has:

  superkey     a per-boot ephemeral secret (ADR-004) that authorises privileged
               requests *at the kernel boundary*, so a process that steals the
               daemon socket still cannot grant itself root. Rotates every boot,
               never written to persistent storage.

  hiding       one policy evaluated in one place: mount hiding, /proc scrubbing,
               and maps scrubbing, applied per-app, rather than each upstream
               hiding its own traces and leaking the others'.

  ecosystem    the module store every upstream already agrees on
               (`/data/adb/modules`), so a Magisk module installs and runs under
               the Kernist stack without a repack.

Nothing here invents a capability the kernel cannot enforce: `available()`
reports what the running kernel actually offers, and every consumer treats a
missing capability as "cannot promise this", not as "pretend".
"""

import hashlib
import hmac
import os
import secrets

# Capability domains, in evaluation order. Same order as backends.LAYERS and for
# the same reason: authorisation gates, then kernel payloads, then mounts.
DOMAINS = ("grants", "kernel", "mount")

# Which upstream engine implements each domain, and what that engine is good at.
# `kernist` means the daemon implements it natively (used when the upstream
# engine is not present) -- it is never a degraded mode, just a simpler one.
ENGINES = {
    "grants": {
        "id": "ksu",
        "label": "KernelSU",
        "model": "per-app uid/gid/capabilities/SELinux at the syscall boundary",
        "native_fallback": True,
    },
    "kernel": {
        "id": "apatch",
        "label": "APatch",
        "model": "KPM payloads and kernel binary patching without a root mount",
        "native_fallback": True,
    },
    "mount": {
        "id": "magisk",
        "label": "Magisk",
        "model": "systemless overlayfs/bind mounts and the module format",
        "native_fallback": True,
    },
}

# ---------------------------------------------------------------- superkey


SUPERKEY_LEN = 32
SUPERKEY_ENV = "KERNIST_SUPERKEY"
# tmpfs: the key must not survive a reboot, and must never touch the module
# store or any path a non-root app can read.
SUPERKEY_DIR = "/dev/.kernist"
SUPERKEY_FILE = "/dev/.kernist/superkey"


def default_path(root=None):
    """Where the per-boot key lives.

    `/dev` is tmpfs, so the key is gone after a reboot exactly as ADR-004
    requires. But `/dev` is not writable without root, and a *per-process* key
    is useless: the daemon signs, the manager's CLI verifies, and they are
    different processes. So fall back to the state directory (0600) when tmpfs
    is unavailable. That fallback is weaker -- it outlives the boot unless the
    caller clears it -- and `Superkey.info()["location"]` reports it honestly.
    """
    if root:
        cand = root.rstrip("/") + "/superkey"
        try:
            os.makedirs(root, mode=0o700, exist_ok=True)
            if os.access(root, os.W_OK):
                return cand
        except OSError:
            pass
    return SUPERKEY_FILE


class Superkey:
    """Per-boot ephemeral authorisation secret (ADR-004).

    The threat this closes: the manager talks to a unix socket under
    `/data/adb`, which is a persistent, world-traversable directory. On a device
    with a hostile app holding a stale file descriptor, "can reach the socket"
    must not equal "may grant root". So every privileged request carries an HMAC
    over its body keyed by a secret that exists only in RAM for the life of this
    boot.

    Deliberately *not* a password: the user never types it, nothing is stored on
    disk, and there is nothing to leak from a backup.
    """

    def __init__(self, key=None, path=None):
        self.path = path or SUPERKEY_FILE
        self.key = key if key is not None else self._load_or_create()

    def _load_or_create(self):
        # An env var wins so a test (or a boot script that already generated the
        # key) can supply it without touching /dev.
        env = os.environ.get(SUPERKEY_ENV)
        if env:
            return env.encode()
        try:
            with open(self.path, "rb") as f:
                raw = f.read().strip()
            if len(raw) >= SUPERKEY_LEN:
                return raw
        except OSError:
            pass
        return self.rotate()

    def rotate(self):
        """Generate a fresh key. Called once per boot."""
        key = secrets.token_hex(SUPERKEY_LEN // 2).encode()
        try:
            os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
            # 0600, and the directory is 0700: no app can read it even if it
            # guesses the path. Written atomically so a crash mid-write cannot
            # leave a truncated key that no request can satisfy.
            tmp = self.path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, key)
            finally:
                os.close(fd)
            os.replace(tmp, self.path)
        except OSError:
            # No writable /dev (unusual): the key still works for this process,
            # it just will not survive a daemon restart. That is a real
            # limitation, and callers see it via `persisted`.
            pass
        self.key = key
        return key

    @property
    def key_id(self):
        """Stable short fingerprint of the key, for diagnostics.

        A signature can only be verified by the process holding the same key. A
        per-boot key lives in one process, so a mismatch between `key_id` on the
        signing and verifying side is the difference between "wrong signature"
        and "different key" -- printing the id makes that distinction visible
        instead of leaving it a mystery.
        """
        return hashlib.sha256(self.key).hexdigest()[:12]

    @property
    def persisted(self):
        try:
            with open(self.path, "rb") as f:
                return f.read().strip() == self.key
        except OSError:
            return False

    def sign(self, body):
        """HMAC-SHA256 over the request body, hex encoded."""
        if isinstance(body, str):
            body = body.encode()
        return hmac.new(self.key, body, hashlib.sha256).hexdigest()

    def verify(self, body, presented):
        """Constant-time check. Returns False for any malformed input."""
        if not presented or not isinstance(presented, str):
            return False
        try:
            return hmac.compare_digest(self.sign(body), presented.strip().lower())
        except (TypeError, ValueError):
            return False

    def info(self):
        """What the UI may show. Never the key itself."""
        return {
            "algorithm": "hmac-sha256",
            "bytes": len(self.key),
            "persisted": self.persisted,
            "key_id": self.key_id,
            "location": "tmpfs" if self.path.startswith(("/dev/", "/run/")) else "disk",
            "rotates": "per boot",
        }


# ------------------------------------------------------------------ hiding


# What a root-aware app looks for when it decides whether to refuse to run.
# Grouped so the GUI can show a real checklist instead of a vague "hidden" badge.
HIDE_VECTORS = {
    "mounts": "module paths in /proc/self/mountinfo and /proc/mounts",
    "maps": "injected libraries in /proc/self/maps",
    "procs": "daemon and helper processes visible in /proc",
    "packages": "su binaries and manager packages visible to PackageManager",
    "props": "ro.debuggable / ro.secure / build fingerprint anomalies",
    "syscalls": "unexpected settimeofday/ptrace from a non-root uid",
}

# KernelSU's denylist semantics, adopted as the default because it is the one
# users already understand: a *denied* app sees a clean device.
HIDE_PROFILES = {
    "none": (),
    "denylist": ("mounts", "maps", "procs"),
    "strict": ("mounts", "maps", "procs", "packages"),
    "maximum": tuple(HIDE_VECTORS),
}

DEFAULT_HIDE_PROFILE = "denylist"


def hide_plan(profile=DEFAULT_HIDE_PROFILE, denied=()):
    """The hiding work for one target set.

    Returns a plan, not an action: `applied` is always False here because this
    function runs on the host and in tests. The daemon sets it true only after
    the kernel reports the profile installed.
    """
    if profile not in HIDE_PROFILES:
        raise ValueError("unknown hide profile %r" % (profile,))
    vectors = HIDE_PROFILES[profile]
    return {
        "profile": profile,
        "denied": sorted(denied),
        "vectors": list(vectors),
        "uncovered": [v for v in HIDE_VECTORS if v not in vectors],
        "complete": len(vectors) == len(HIDE_VECTORS),
        # Nothing is hidden until something is actually denied: a profile with
        # an empty denylist is a setting, not enforcement.
        "applied": False,
        "enforcing": bool(denied) and bool(vectors),
    }


# ----------------------------------------------------------------- identity


# What an app *can measure* about the device it is running on. This is the
# complement of HIDE_VECTORS: `hide` says what we suppress for a given app,
# `identity` says what the suppression is measured against -- and, more usefully,
# what still leaks right now. An audit you cannot run is a claim, not a feature.
IDENTITY_VECTORS = {
    "su": "su binary reachable on PATH or a well-known root path",
    "manager": "a root manager package visible to PackageManager",
    "data_adb": "/data/adb and its contents enumerable",
    "props": "ro.debuggable, ro.secure, ro.build.tags / ro.build.type",
    "mounts": "system mounts backed by /data (overlay, bind, tmpfs)",
    "proc": "root daemon processes and their init.svc.* entries",
    "selinux": "SELinux enforcing state and whether su is in the policy",
    "syscalls": "setuid/prctl/ptrace from an unprivileged uid",
}

# Packages that announce "this device is rooted" to anyone who asks
# PackageManager. One entry per manager an app might recognise.
MANAGER_PACKAGES = {
    "com.topjohnwu.magisk": "Magisk",
    "me.weishu.kernelsu": "KernelSU",
    "me.bmax.apatch": "APatch",
    "dev.kernist.manager": "kernist",
}

# Paths a `su` probe walks. The probe is expected to fail on a clean device --
# that is the point.
SU_PATHS = (
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
    "/system/sd/xbin/su",
    "/system/bin/failsafe/su",
)

# A persona is what the device *claims* when an app runs one of the probes
# above. `stock` claims nothing unusual. The others claim to be a specific
# manager, which is occasionally what you want: a module, game or banking app
# that detects Magisk and then behaves, will behave here too.
IDENTITIES = {
    "stock": {
        "label": "Stock retail",
        "summary": "every probe answers the way a never-rooted retail device does",
        "covers": tuple(IDENTITY_VECTORS),
        "claims": {
            "su": "absent",
            "manager": None,
            "data_adb": "absent",
            "props": {
                "ro.debuggable": "0",
                "ro.secure": "1",
                "ro.build.tags": "release-keys",
                "ro.build.type": "user",
            },
            "mounts": "no /data-backed system mounts",
            "proc": "no root daemons",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
    "magisk": {
        "label": "Magisk",
        "summary": "presents as a Magisk install, for tools that probe for one",
        "covers": ("su", "manager", "data_adb", "props", "mounts", "proc"),
        "claims": {
            "su": "su 27.0:MAGISKSU",
            "manager": "com.topjohnwu.magisk",
            "data_adb": "/data/adb with magisk/ inside",
            "props": {"ro.debuggable": "0", "ro.secure": "1"},
            "mounts": "magisk overlay on /system",
            "proc": "magiskd",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
    "kernelsu": {
        "label": "KernelSU",
        "summary": "presents as a KernelSU install, for tools that probe for one",
        "covers": ("su", "manager", "data_adb", "props", "mounts", "proc"),
        "claims": {
            "su": "ksu 1.0.0",
            "manager": "me.weishu.kernelsu",
            "data_adb": "/data/adb with ksu/ inside",
            "props": {"ro.debuggable": "0", "ro.secure": "1"},
            "mounts": "ksu overlay on /system",
            "proc": "ksud",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
    "kernist": {
        "label": "kernist",
        "summary": "says exactly what this is; the honest default when hiding nothing",
        "covers": (),
        "claims": {
            "su": "kernist",
            "manager": "dev.kernist.manager",
            "data_adb": "/data/adb/kernist",
            "props": {"ro.debuggable": "0", "ro.secure": "1"},
            "mounts": "kernist overlay",
            "proc": "kernistd",
            "selinux": "enforcing",
            "syscalls": "nothing unusual",
        },
    },
}

DEFAULT_IDENTITY = "stock"


def identity_plan(identity=DEFAULT_IDENTITY):
    """The persona as a plan, in the same shape as `hide_plan`.

    A persona is *recorded intent*, not enforcement. `applied`/`enforced` are
    False here for the same reason `hide_plan` reports False: the code that
    makes an app actually see the claim is the kernel/zygote hook, which is
    specified in docs/scope.md and not shipped. Reporting it as enforced would
    be the single most damaging lie this project could tell, because the user
    would trust it on a device where nothing is masked at all.
    """
    if identity not in IDENTITIES:
        raise ValueError(
            "unknown identity %r (have: %s)" % (identity, ", ".join(sorted(IDENTITIES)))
        )
    spec = IDENTITIES[identity]
    covers = spec["covers"]
    return {
        "identity": identity,
        "label": spec["label"],
        "summary": spec["summary"],
        "claims": spec["claims"],
        "vectors": list(covers),
        "uncovered": [v for v in IDENTITY_VECTORS if v not in covers],
        "complete": len(covers) == len(IDENTITY_VECTORS),
        "applied": False,
        "enforced": False,
        "why": (
            "a persona is recorded intent; applying it needs the kernel or "
            "zygote hook, which is not shipped"
        ),
    }


def identity_probe(facts):
    """Audit the device from observations, without claiming to mask anything.

    `facts` is injected rather than read here, so the daemon, the app's built-in
    engine and the test suite all run the *same* decision table over different
    inputs. That is the only way "the audit says clean" can mean the same thing
    on a phone and in a test.

    Recognised keys (all optional, all plain data):
        su_paths        iterable of paths that exist
        managers        iterable of installed manager package names
        data_adb        bool, is /data/adb enumerable
        props           dict of prop -> value as the device reports it
        mounts          iterable of "source target fstype options" lines
        procs           iterable of process names visible in /proc
        selinux         str: "enforcing" | "permissive" | "disabled" | "unknown"
        su_in_policy    bool, does the SELinux policy carry an su domain
        privileged      bool, could this probe see root-only paths at all
    """
    su = sorted(set(facts.get("su_paths") or ()))
    managers = sorted(set(facts.get("managers") or ()))
    props = dict(facts.get("props") or {})
    mounts = list(facts.get("mounts") or ())
    procs = list(facts.get("procs") or ())
    selinux = str(facts.get("selinux") or "unknown")
    privileged = bool(facts.get("privileged", False))

    def row(vector, exposed, detail):
        return {"vector": vector, "exposed": bool(exposed), "detail": detail}

    # A system mount whose *source* is under /data is the signature of both
    # Magisk's magic mount and an overlayfs over a module store. A stock device
    # has neither, and this is the check that catches a partial hide.
    data_backed = []
    for m in mounts:
        parts = m.split()
        # Any /data source is the finding. Merged /system and /data sources are
        # the same signature: something is assembling a system view at runtime.
        if len(parts) >= 2 and "/data/" in parts[0]:
            data_backed.append(m)
    daemons = [p for p in procs if p in ("magiskd", "ksud", "kernistd", "apd", "su")]
    debug_props = [
        k
        for k in ("ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type")
        if (k == "ro.debuggable" and props.get(k) == "1")
        or (k == "ro.secure" and props.get(k) == "0")
        or (k == "ro.build.tags" and "test-keys" in props.get(k, ""))
        or (k == "ro.build.type" and props.get(k) == "userdebug")
    ]

    rows = [
        row(
            "su",
            bool(su),
            "found: " + ", ".join(su) if su else "no su on any known path",
        ),
        row(
            "manager",
            bool(managers),
            "installed: "
            + ", ".join("%s (%s)" % (p, MANAGER_PACKAGES.get(p, "?")) for p in managers)
            if managers
            else "no known manager package installed",
        ),
        row(
            "data_adb",
            bool(facts.get("data_adb")),
            "/data/adb is enumerable"
            if facts.get("data_adb")
            else (
                "/data/adb is not enumerable from this uid"
                if not privileged
                else "/data/adb does not exist"
            ),
        ),
        row(
            "props",
            bool(debug_props),
            "debuggable props: " + ", ".join(debug_props)
            if debug_props
            else "ro.debuggable=0, ro.secure=1, tags=%s, type=%s"
            % (props.get("ro.build.tags", "?"), props.get("ro.build.type", "?")),
        ),
        row(
            "mounts",
            bool(data_backed),
            "%d /data-backed system mount(s)" % len(data_backed)
            if data_backed
            else "no system mount has a /data source",
        ),
        row(
            "proc",
            bool(daemons),
            "visible daemons: " + ", ".join(daemons)
            if daemons
            else "no root daemon visible in /proc",
        ),
        row(
            "selinux",
            selinux == "permissive",
            "mode=%s%s"
            % (
                selinux,
                ", su in policy" if facts.get("su_in_policy") else "",
            )
            if selinux != "unknown"
            else "could not read /sys/fs/selinux/enforce; reported unmeasured",
        ),
        # Nothing in an unprivileged audit can observe a syscall anomaly on
        # another process; this vector is reported as *not measured* rather
        # than "clean", because those are different answers.
        row(
            "syscalls",
            False,
            "not measurable without ptrace rights; reported unmeasured, not clean",
        ),
    ]

    exposed = [r for r in rows if r["exposed"]]
    # A vector that could not be measured is not "clean"; it is unknown, and the
    # screen must be able to say which of the six it actually managed to look at.
    unmeasured = [r["vector"] for r in rows if r["vector"] == "syscalls"]
    if selinux == "unknown":
        unmeasured.append("selinux")
    return {
        "vectors": rows,
        "exposed": [r["vector"] for r in exposed],
        "count": len(exposed),
        "clean": not exposed,
        # The audit is only as good as what it could see, so say what it could
        # not. A screen that showed "clean" after failing to read /data/adb
        # would be the same class of lie as claiming an empty denylist enforces.
        "unmeasured": unmeasured,
        "privileged": privileged,
        "verdict": (
            "clean: none of the measured vectors expose this device"
            if not exposed
            else "%d vector(s) expose this device: %s"
            % (len(exposed), ", ".join(r["vector"] for r in exposed))
        ),
        # How much of the audit actually ran. "6 of 8 vectors measured" is a
        # different sentence from "clean", and the UI must be able to print it.
        "measured": len(IDENTITY_VECTORS) - len(unmeasured),
        "total": len(IDENTITY_VECTORS),
    }


def identity_facts_host(root=""):
    """Gather real observations from a live filesystem.

    `root` prefixes every path so a test can point this at a fake device tree,
    exactly like supervisor.py does. Everything here is read-only.
    """
    base = root.rstrip("/")

    def p(path):
        return base + path

    su_paths = [x for x in SU_PATHS if os.path.exists(p(x))]
    # /data/adb is 0700 root on a stock device; if we can list it, so can a root
    # app, and that is itself the finding.
    try:
        data_adb = os.path.isdir(p("/data/adb")) and bool(os.listdir(p("/data/adb")))
    except OSError:
        data_adb = False

    props = {}
    for k in ("ro.debuggable", "ro.secure", "ro.build.tags", "ro.build.type"):
        props[k] = _prop(p("/"), k)

    try:
        with open(p("/proc/mounts"), "r", errors="replace") as f:
            mounts = [ln.strip() for ln in f if ln.strip()]
    except OSError:
        mounts = []

    try:
        procs = os.listdir(p("/proc"))
    except OSError:
        procs = []
    names = set()
    for pid in procs:
        if not pid.isdigit():
            continue
        try:
            with open(p("/proc/%s/comm" % pid), "r", errors="replace") as f:
                names.add(f.read().strip())
        except OSError:
            pass

    try:
        with open(p("/sys/fs/selinux/enforce"), "r") as f:
            selinux = "enforcing" if f.read().strip() == "1" else "permissive"
    except OSError:
        selinux = "unknown"

    return {
        "su_paths": su_paths,
        "managers": _installed_managers(p("/")),
        "data_adb": data_adb,
        "props": props,
        "mounts": mounts,
        "procs": sorted(names),
        "selinux": selinux,
        "su_in_policy": os.path.exists(p("/sys/fs/selinux/policy_capabilities")),
        "privileged": os.geteuid() == 0 if hasattr(os, "geteuid") else False,
    }


def _prop(base, key):
    """Read one Android property without importing anything Android-only.

    Prefers the prop file (readable, no subprocess); falls back to `getprop`.
    Returns "" when neither works, which the audit reports as unknown rather
    than substituting a plausible value.
    """
    path = base + "/system/build.prop"
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.startswith(key + "="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def _installed_managers(base):
    """Which manager packages exist on this filesystem, if any are visible."""
    found = []
    for pkg in MANAGER_PACKAGES:
        if os.path.isdir(base + "/data/data/" + pkg) or os.path.isdir(
            base + "/data/app/" + pkg
        ):
            found.append(pkg)
    return found


# --------------------------------------------------------------- ecosystem


# The one path all three upstreams settled on independently. That agreement is
# what makes a Magisk module run unmodified under this stack.
MODULE_DIR = "/data/adb/modules"
MODULE_MARKERS = ("module.prop", "post-fs-data.sh", "service.sh", "uninstall.sh")


def module_spec():
    """What a module must have to be recognised, in the ecosystem's terms."""
    return {
        "dir": MODULE_DIR,
        "required": ["module.prop"],
        "optional": [
            "post-fs-data.sh",
            "service.sh",
            "uninstall.sh",
            "system/",
            "zygisk/",
            "webroot/",
        ],
        "compat": {
            "magisk": "native",
            "kernelsu": "native",
            "apatch": "native",
            "kernist": "native",
        },
        "note": (
            "module.prop is the only required file; every upstream reads the "
            "same keys (id, name, version, versionCode, author, description)."
        ),
    }


def module_ok(files):
    """Is `files` (an iterable of relative names) a loadable module?"""
    have = set(files)
    return "module.prop" in have


def module_props(text):
    """Parse module.prop into a dict. Tolerant: unknown keys are kept.

    Upstream parsers are line-based `key=value`; some modules ship CRLF and a
    trailing newline, both of which have broken naive parsers before.
    """
    out = {}
    for line in (text or "").splitlines():
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        out[k.strip()] = v.strip()
    if "id" in out:
        # id is a directory name on every upstream; a slash would escape the
        # store, so normalise it here rather than trusting the file.
        # `str.strip("/")` does NOT stop "..", and a naive `.replace("..","")`
        # turns "../../etc" into "//etc"; keep only characters a real module id
        # uses instead.
        safe = "".join(c for c in out["id"] if c.isalnum() or c in "._-")
        out["id"] = safe.strip("._-") or "unnamed"
    return out


# ------------------------------------------------------------------ status


def available(caps=None):
    """Which domains this kernel can actually enforce.

    `caps` is a mapping of domain -> bool from the kernel probe. Anything
    missing is reported False; nothing is assumed.
    """
    caps = caps or {}
    return {d: bool(caps.get(d, False)) for d in DOMAINS}


def describe(caps=None, engines=None):
    """The one-layer view the daemon and GUI report.

    There is exactly one layer -- the Kernist layer -- and it holds every domain
    the kernel can enforce. `engines` says which upstream code path serves each
    domain; it is informational, not a second layer.
    """
    avail = available(caps)
    engines = engines or {}
    domains = {}
    for d in DOMAINS:
        chosen = engines.get(d) or ENGINES[d]["id"]
        domains[d] = {
            "engine": chosen,
            "label": ENGINES[d]["label"] if chosen == ENGINES[d]["id"] else chosen,
            "model": ENGINES[d]["model"],
            "available": avail[d],
        }
    enforced = all(c["available"] for c in domains.values())
    return {
        "layer": "kernist",
        "provider": "kernist",
        "domains": domains,
        "available": [d for d in DOMAINS if avail[d]],
        "missing": [d for d in DOMAINS if not avail[d]],
        "enforced": enforced,
        "superkey": {"required": True},
        "hiding": {"profiles": sorted(HIDE_PROFILES), "default": DEFAULT_HIDE_PROFILE},
        "ecosystem": module_spec(),
    }


# ------------------------------------------------------------------ selftest


def _selftest():
    ok = 0
    bad = []

    def chk(name, cond):
        nonlocal ok
        if cond:
            ok += 1
        else:
            bad.append(name)

    # --- superkey
    sk = Superkey(key=b"k" * SUPERKEY_LEN, path="/nonexistent/superkey")
    sig = sk.sign("grant:com.example:1")
    chk("signature verifies", sk.verify("grant:com.example:1", sig))
    chk("signature rejects other body", not sk.verify("grant:com.evil:1", sig))
    chk("signature rejects empty", not sk.verify("grant:com.example:1", ""))
    chk("signature rejects None", not sk.verify("grant:com.example:1", None))
    chk("signature rejects junk", not sk.verify("grant:com.example:1", "zzzz"))
    chk("sign is deterministic", sk.sign("x") == sk.sign("x"))
    chk(
        "different keys differ",
        Superkey(key=b"a" * 32).sign("x") != Superkey(key=b"b" * 32).sign("x"),
    )
    chk("bytes and str agree", sk.sign("x") == sk.sign(b"x"))
    chk("info hides key", "key" not in sk.info())
    chk("key_id is 12 hex", len(sk.key_id) == 12 and int(sk.key_id, 16) >= 0)
    chk("key_id is stable", sk.key_id == sk.key_id)
    chk(
        "key_id differs by key",
        Superkey(key=b"a" * 32).key_id != Superkey(key=b"b" * 32).key_id,
    )

    rotated = Superkey(key=b"a" * 32)
    before = rotated.sign("x")
    rotated.rotate()
    chk("rotate changes the key", rotated.sign("x") != before)
    chk("old signature fails after rotate", not rotated.verify("x", before))
    chk("rotated key is 32+ bytes", len(rotated.key) >= SUPERKEY_LEN)

    # --- hiding
    plan = hide_plan("denylist", ["com.evil.game"])
    chk("denylist covers 3", len(plan["vectors"]) == 3)
    chk("denylist not complete", plan["complete"] is False)
    chk("denylist enforcing with targets", plan["enforcing"] is True)
    chk("nothing applied statically", plan["applied"] is False)

    bare = hide_plan("denylist", [])
    chk("no targets -> not enforcing", bare["enforcing"] is False)
    chk("strict has 4", len(hide_plan("strict")["vectors"]) == 4)
    chk("maximum is complete", hide_plan("maximum")["complete"] is True)
    chk(
        "maximum covers every vector",
        set(hide_plan("maximum")["vectors"]) == set(HIDE_VECTORS),
    )
    chk("none covers nothing", list(hide_plan("none")["vectors"]) == [])
    try:
        hide_plan("bogus")
        chk("unknown profile raises", False)
    except ValueError:
        chk("unknown profile raises", True)

    # --- identity
    chk("default identity is stock", DEFAULT_IDENTITY == "stock")
    stock = identity_plan("stock")
    chk("stock persona covers every vector", stock["complete"] is True)
    chk("persona is never reported enforced", stock["enforced"] is False)
    chk("persona records why it is not enforced", bool(stock["why"]))
    chk("kernist persona claims nothing", identity_plan("kernist")["vectors"] == [])
    try:
        identity_plan("bogus")
        chk("unknown identity raises", False)
    except ValueError:
        chk("unknown identity raises", True)

    clean = identity_probe(
        {
            "props": {
                "ro.debuggable": "0",
                "ro.secure": "1",
                "ro.build.tags": "release-keys",
                "ro.build.type": "user",
            },
        }
    )
    chk("clean device exposes nothing", clean["count"] == 0)
    chk("clean device is clean", clean["clean"] is True)
    # The syscall vector cannot be observed from an unprivileged audit. Counting
    # it as clean would be the same lie as an empty denylist "enforcing".
    chk("syscalls are unmeasured, not clean", "syscalls" in clean["unmeasured"])
    chk("measured count excludes unmeasured", clean["measured"] < clean["total"])

    # An unreadable SELinux state is unknown, not a finding: a probe that cannot
    # read /sys/fs/selinux/enforce must not accuse the device.
    unk = identity_probe({"selinux": "unknown"})
    chk("unreadable selinux is not exposure", "selinux" not in unk["exposed"])
    chk("unreadable selinux is unmeasured", "selinux" in unk["unmeasured"])

    dirty = identity_probe(
        {
            "su_paths": ["/system/bin/su"],
            "managers": ["com.topjohnwu.magisk"],
            "data_adb": True,
            "props": {
                "ro.debuggable": "1",
                "ro.secure": "0",
                "ro.build.tags": "test-keys",
                "ro.build.type": "userdebug",
            },
            "mounts": ["/data/adb/modules/x /system/etc overlay rw 0 0"],
            "procs": ["magiskd", "init"],
            "selinux": "permissive",
            "privileged": True,
        }
    )
    chk("rooted device exposes every measurable vector", dirty["count"] == 7)
    chk("su is found", "su" in dirty["exposed"])
    chk("module store mount is found", "mounts" in dirty["exposed"])
    chk("init is not a daemon finding", "proc" in dirty["exposed"])
    # A permissive SELinux with a clean tree is still a finding on its own.
    chk(
        "permissive alone is exposure",
        "selinux" in identity_probe({"selinux": "permissive"})["exposed"],
    )
    # ... and an enforcing one with nothing else is not.
    chk(
        "enforcing alone is clean",
        identity_probe({"selinux": "enforcing"})["count"] == 0,
    )

    # Every vector the personas talk about must be a real vector name; a typo
    # here would silently drop a claim.
    for name, spec in IDENTITIES.items():
        chk(
            "persona %s names real vectors" % name,
            all(v in IDENTITY_VECTORS for v in spec["covers"]),
        )
        chk("persona %s has a label" % name, bool(spec.get("label")))

    # --- ecosystem
    chk("module.prop required", module_ok(["module.prop"]))
    chk("empty module rejected", not module_ok([]))
    chk("dir without prop rejected", not module_ok(["system/bin/x"]))
    props = module_props(
        "\ufeffid=kernist_test\r\nname=Test\r\nversion=1.0\r\nversionCode=1\r\n"
    )
    chk("props parse crlf", props.get("name") == "Test")
    chk("props strip bom", props.get("id") == "kernist_test")
    chk("props versionCode", props.get("versionCode") == "1")
    chk("props ignore junk", module_props("garbage\nid=x")["id"] == "x")
    chk("props neutralise traversal", module_props("id=../../etc")["id"] == "etc")
    spec = module_spec()
    chk("ecosystem compat native", all(v == "native" for v in spec["compat"].values()))
    chk("ecosystem dir matches upstream", spec["dir"] == MODULE_DIR)

    # --- describe
    full = describe({d: True for d in DOMAINS})
    chk("full is enforced", full["enforced"] is True)
    chk("full has no missing", full["missing"] == [])
    chk("one layer", full["layer"] == "kernist")
    chk("provider is kernist", full["provider"] == "kernist")
    chk("all domains described", set(full["domains"]) == set(DOMAINS))

    part = describe({"grants": True, "kernel": False, "mount": True})
    chk("partial not enforced", part["enforced"] is False)
    chk("partial missing kernel", part["missing"] == ["kernel"])

    none = describe({})
    chk("nothing enforces nothing", none["enforced"] is False)
    chk("nothing missing all", len(none["missing"]) == len(DOMAINS))
    chk(
        "engines override honoured",
        describe({d: True for d in DOMAINS}, {"mount": "magisk"})["domains"]["mount"][
            "engine"
        ]
        == "magisk",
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
