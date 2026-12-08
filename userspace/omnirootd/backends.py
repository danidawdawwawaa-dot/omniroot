"""Merged enforcement -- all available backends active at once.

The original design (ADR-003) treated the three upstreams as *alternatives*: pick
`app_profile` (KernelSU's model) **or** `kernelpatch` (APatch's) **or**
`userspace` (Magisk's). That is the wrong shape for this project. Magisk,
KernelSU and APatch are not competing answers to one question -- they solve
*different* questions:

  * KernelSU answers "how does the kernel know an app is allowed?"
    per-app uid/gid/capability/SELinux rules enforced at the syscall boundary.
  * APatch answers "how do I load kernel code on a locked-down GKI kernel?"
    via KPM modules and kernel binary patching, with no full root mount needed.
  * Magisk answers "how do I replace files under /system without touching it?"
    via overlayfs/bind mounts and the module format everyone else adopted.

So a device should run **all three layers at once**, and the merged result is
strictly more capable than any one alone. This module expresses that.

What is kept from the old design: `backend` is still a persisted, selectable
name, and `omnirootd backend get` still prints a single value -- but that value
is now the **composition mode** (`merged` when more than one layer is present),
because existing callers, tests and the manager parse it that way. The
individual layer state is reported by `backends` and `layers`.

Vocabulary, matching how the upstreams actually work:

  layer     a capability domain the device has (grants / kernel / mount)
  provider  which upstream contributed it (ksu / apatch / magisk / omniroot)
  mode      how the layers are combined: merged | partial | single

Nothing here is a "fallback": `userspace` is not a degraded `app_profile`. It is
the filesystem layer, which the other two both still need.
"""

# Capability domains, in the order they are evaluated. Order matters: a grant
# decision (layer 1) gates whether a process may act at all; kernel payloads
# (layer 2) must be loaded before mounts (layer 3) so a KPM can install a
# filesystem driver the mount layer then uses.
LAYERS = ("grants", "kernel", "mount")

# Which provider owns each layer. `omniroot` means the merged stack supplies it
# itself -- this is what makes the metamodule requirement disappear (ADR-002):
# the mount layer is ours, not a third-party module's.
PROVIDERS = {
    "grants": "ksu",
    "kernel": "apatch",
    "mount": "omniroot",
}

PROVIDER_LABEL = {
    "ksu": "KernelSU",
    "apatch": "APatch",
    "magisk": "Magisk",
    "omniroot": "omniroot",
}

# Back-compat: these were the names `backend get/set` returned before the merge,
# and `docs/decisions.md` ADR-007 records that they are now *layers*, not choices.
LEGACY_BACKENDS = ("app_profile", "kernelpatch", "userspace")


def _truth(v):
    return bool(v)


def compose(probe):
    """Build the merged backend description from a capability probe.

    `probe` is a mapping like::

        {"app_profile": True, "kernelpatch": False, "userspace": True}

    i.e. the raw availability facts, which the caller gets from the kernel
    (`omnirootd caps`) or, on a stock device, from plain file checks.

    Returns a dict with the layers that are actually usable and the mode that
    describes the combination. A layer whose provider is unavailable is dropped
    rather than degraded: claiming a grants layer we cannot enforce would make
    every later authorisation decision a lie.
    """
    avail = {k: _truth(probe.get(k)) for k in LEGACY_BACKENDS}

    layers = {}
    if avail["app_profile"]:
        layers["grants"] = {"provider": "ksu", "enforced": True}
    if avail["kernelpatch"]:
        layers["kernel"] = {"provider": "apatch", "enforced": True}
    if avail["userspace"]:
        # Filesystem layer. Always present -- even with no root the module tree
        # and its plan exist, they just are not mounted. `enforced` is False so
        # nothing downstream can mistake "planned" for "mounted".
        layers["mount"] = {"provider": "omniroot", "enforced": False}

    active = [k for k in LAYERS if k in layers]
    if len(active) == len(LAYERS):
        mode = "merged"
    elif len(active) > 1:
        mode = "partial"
    elif active:
        mode = "single"
    else:
        mode = "none"

    return {
        "mode": mode,
        "layers": layers,
        "active": active,
        "missing": [k for k in LAYERS if k not in layers],
        "merged": mode == "merged",
        # What the merged stack can do that no single upstream can: this is the
        # whole point of the project, so it is computed, not asserted.
        "unlocked": _unlocked(layers),
    }


def _unlocked(layers):
    """Capabilities that exist only because the layers are combined."""
    have = set(layers)
    out = []
    if {"grants", "mount"} <= have:
        out.append("per-app grants plus systemless mounts")
    if {"kernel", "mount"} <= have:
        out.append("KPM payloads alongside module mounts")
    if {"grants", "kernel", "mount"} <= have:
        out.append("per-app policy, kernel payloads and mounts in one namespace")
    return out


def probe_from_fs(root, exists=__import__("os").path.exists):
    """Cheap on-device probe: which upstreams left traces around.

    Used when the kernel cannot be asked. Deliberately conservative: a marker
    file is evidence a tool ran, not proof a layer is enforced, so `userspace`
    (our own mount layer) is always on and the other two are only reported when
    their state directory exists.
    """
    return {
        "app_profile": bool(exists("/data/adb/ksu")) or bool(exists(root + "/ksu")),
        "kernelpatch": bool(exists("/data/adb/ap")) or bool(exists(root + "/ap")),
        "userspace": True,
    }


def summary(desc):
    """One-line human summary, used by `omnirootd backends` and the manager."""
    if desc["mode"] == "none":
        return "no layers"
    parts = []
    for name in desc["active"]:
        p = desc["layers"][name]["provider"]
        parts.append("%s:%s" % (name, PROVIDER_LABEL.get(p, p)))
    return " + ".join(parts)


# --------------------------------------------------------------------- selftest


def _selftest():
    ok = 0
    bad = []

    def chk(name, cond):
        nonlocal ok
        if cond:
            ok += 1
        else:
            bad.append(name)

    full = compose({"app_profile": True, "kernelpatch": True, "userspace": True})
    chk("all three -> merged", full["mode"] == "merged")
    chk("all three -> 3 active", full["active"] == ["grants", "kernel", "mount"])
    chk("all three -> merged flag", full["merged"] is True)
    chk("all three -> unlocked 3", len(full["unlocked"]) == 3)

    ksu_only = compose({"app_profile": True, "kernelpatch": False, "userspace": True})
    chk("ksu+fs -> partial", ksu_only["mode"] == "partial")
    chk("ksu+fs -> grants active", "grants" in ksu_only["active"])
    chk("ksu+fs -> kernel missing", ksu_only["missing"] == ["kernel"])
    chk(
        "ksu+fs -> unlocked 1",
        ksu_only["unlocked"] == ["per-app grants plus systemless mounts"],
    )

    ap_only = compose({"app_profile": False, "kernelpatch": True, "userspace": True})
    chk("ap+fs -> partial", ap_only["mode"] == "partial")
    chk("ap+fs -> kernel active", "kernel" in ap_only["active"])
    chk("ap+fs -> grants missing", "grants" in ap_only["missing"])

    # No root at all: the mount layer is still reported, but not enforced. This
    # is the one case that must never claim enforcement.
    bare = compose({"app_profile": False, "kernelpatch": False, "userspace": True})
    chk("bare -> single", bare["mode"] == "single")
    chk("bare -> mount not enforced", bare["layers"]["mount"]["enforced"] is False)
    chk("bare -> nothing unlocked", bare["unlocked"] == [])

    none = compose({"app_profile": False, "kernelpatch": False, "userspace": False})
    chk("nothing -> none", none["mode"] == "none")
    chk("nothing -> no active", none["active"] == [])

    # A layer is never reported as enforced unless its provider is present.
    chk("no phantom grants", "grants" not in bare["layers"])
    chk("no phantom kernel", "kernel" not in bare["layers"])

    # The mount layer belongs to us, which is what removes the metamodule need.
    chk("mount layer is ours", full["layers"]["mount"]["provider"] == "omniroot")
    chk("no metamodule in unlocked", not any("meta" in u for u in full["unlocked"]))

    chk(
        "summary merged",
        summary(full) == "grants:KernelSU + kernel:APatch + mount:omniroot",
    )
    chk("summary bare", summary(bare) == "mount:omniroot")
    chk("summary none", summary(none) == "no layers")

    # Ordering is fixed so the manager can rely on it.
    chk("layer order stable", LAYERS == ("grants", "kernel", "mount"))

    if bad:
        print("selftest: FAIL (%d ok, %d bad)" % (ok, len(bad)))
        for b in bad:
            print("  FAIL", b)
        return 1
    print("selftest: PASS (%d checks)" % ok)
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
