# Decisions (ADRs)

## ADR-001 — One daemon, one state directory
**Context:** Magisk uses `magiskd` + `/data/adb/magisk`; KernelSU uses
`/data/adb/ksu`; APatch uses `/data/adb/ap`. Running a merged stack naively means
three daemons fighting over mount namespaces and `/data/adb`.
**Decision:** one process, `omnirootd`, one state root `/data/adb/omniroot`, with
`modules/`, `grants.db`, `omnipolicy` (compiled sepolicy), `backend` (selected
backend marker), `kpm/`.
**Consequence:** modules and grants survive a backend change. Migration from any
of the three is a one-shot import (`modules/convert.py`).

## ADR-002 — Mount engine built in, not a metamodule
**Context:** since KernelSU v3.0 and APatch 11219, module files under `/system`
are only mounted if a metamodule (meta-overlayfs, Mountify) is installed. That is
the single most common "my module doesn't work" failure on non-Magisk roots.
**Decision:** ship the mount engine in `omnirootd`. OverlayFS where the kernel
allows it, bind-mount fallback otherwise; the choice is automatic per mount point.
**Consequence:** "install module → it works" holds on every backend. Users who
want a metamodule can still install one; ours steps aside if it detects one.

## ADR-003 — Backend is a plugin, not a fork
**Context:** the three projects each bake their enforcement into the whole code
base, so picking one means losing the others.
**Decision:** `Backend` interface (`grant`, `revoke`, `set_profile`, `kpm_load`,
`probe`). Three implementations ship: `app_profile` (KernelSU model),
`kernelpatch` (APatch model), `userspace` (Magisk model).
**Consequence:** a device gets the best backend it can support; the manager does
not care which. Benchmarks and tests run against the interface, so a new backend
is additive.

## ADR-004 — No user-chosen SuperKey
**Context:** APatch's KernelPatch authorises SuperCall with a "SuperKey" the user
types. APatch's own README warns a weak or leaked key means total device
compromise, and it is more privileged than root. Users paste it into screenshots
and chats.
**Decision:** drop it. The manager receives a **per-boot ephemeral secret** from
the kernel at first contact over the existing authenticated binder channel; the
secret lives only in kernel memory + the manager's locked process memory and
dies at reboot. Authorisation is by (app signature, SELinux domain, uid).
**Consequence:** nothing to leak, nothing to type, no weak-key class of bug.
Trade-off: cannot authorise a non-manager app by pasting a key; that path is
replaced by `omnirootd grant --pkg ... --signature ...`.

## ADR-005 — Zygisk in core, not a module
**Context:** every non-Magisk root makes the user install ReZygisk / NeoZygisk /
Zygisk Next before PlayIntegrityFork or most hiding modules work.
**Decision:** Zygisk injection lives in `omnirootd` (loaded pre-`zygote` from the
ramdisk init hook). Compatible with existing Zygisk modules; bypassed by a
`zygisk.enabled=0` flag.
**Consequence:** hiding modules work out of the box. Cost: we inherit Magisk's
Zygisk maintenance burden, which is real and is why the upstream project keeps
it closed-ish in complexity.

## ADR-006 — Kernel side is specified, not shipped
**Context:** KPM and SUSFS are kernel C. Compiling them needs an NDK/toolchain,
a matching kernel tree per KMI, and a device to test. None of that exists on this
machine.
**Decision:** `kernel/` ships the ABI contract, a compiling stub for the
userspace-facing side, and build instructions per KMI, but no claim that it boots.
**Consequence:** no false "it works". `docs/scope.md` says exactly what a device
run requires.

## ADR-007 — License: GPL-2.0-only for kernel parts, GPL-3.0-or-later elsewhere
**Context:** adopted code provenance. KernelSU is GPL-2.0-only (kernel) +
GPL-3.0-or-later (rest); APatch is GPL-3.0; Magisk is GPL-3.0.
**Decision:** mirror that split so upstream-derived kernel code stays
GPL-2.0-only-compatible.
**Consequence:** redistributing modified kernel code requires source, as with all
three upstreams.
