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

## ADR-003 — Backends are *layers*, not alternatives
**Status:** superseded by ADR-007. Kept because the mistake it records is the
mistake most merged-root projects make.
**Context:** the three projects each bake their enforcement into the whole code
base, so picking one means losing the others.
**Decision (original):** `Backend` interface with three implementations
(`app_profile` / `kernelpatch` / `userspace`); a device gets the best one it can
support and the manager does not care which.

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

## ADR-008 — Merge the three, do not switch between them
**Context:** ADR-003 was wrong. It assumed Magisk, KernelSU and APatch are three
answers to the same question, so a device must choose. They are not. Each solves
a *different* problem:

- **KernelSU** — how the kernel knows an app is allowed: per-app
  uid/gid/capability/SELinux rules at the syscall boundary.
- **APatch** — how to get kernel code onto a locked-down GKI kernel: KPM modules
  and kernel binary patching, with no full root mount needed.
- **Magisk** — how to replace files under `/system` without touching it:
  overlayfs/bind mounts, plus the module format the other two adopted.

Treating them as alternatives throws away two thirds of what a device can do. A
phone with all three is strictly more capable than any single upstream, and that
combination is the actual product.

**Decision:** model three **layers** — `grants`, `kernel`, `mount` — and run all
the layers a device has, simultaneously. Each layer has a **provider** (`ksu`,
`apatch`, `magisk`, `omniroot`); the provider names who contributes the layer,
it is not a choice the user makes. `omniroot` supplies the mount layer itself,
which is what removes the metamodule requirement (ADR-002).

The composed state is reported as a **mode**: `merged` (all three), `partial`
(some), `single` (one), `none`. `omnirootd backend get` still prints one string —
now the mode — because the manager's JSON contract parses it that way.

**Consequences:**
- Nothing is a "fallback". `userspace` is not a degraded `app_profile`; it is the
  filesystem layer, which both others still need.
- A layer whose provider is absent is **dropped, never degraded** — claiming a
  grants layer we cannot enforce would make every later authorisation decision a
  lie. `backends.compose()` enforces this and self-tests it.
- The mount layer is always present but reports `enforced: false` unless there
  really is a root backend doing the mounting. The UI shows "present, not
  enforced" rather than pretending.
- `backends.py` computes what the merge *unlocks* (grants + mounts together, KPM
  + mounts together) instead of asserting it in prose.

## ADR-009 — Vendor upstream code, do not reimplement it
**Status:** accepted, supersedes the "reimplement the engine" approach implied by
the `core/LocalState.kt` work.
**Context:** ADR-008 said run all three layers at once, but said nothing about
*whose code*. Writing our own mount engine, our own grant enforcement and our own
kernel patching would mean re-deriving three projects' worth of hard-won
quirks — and getting them wrong in ways only a device would reveal. The user's
requirement was explicit: use their code, fork it, do not rewrite it. All three
are GPL-3.0 (kernel parts GPL-2.0), which permits combination.

**Decision:** `vendor/magisk/`, `vendor/kernelsu/`, `vendor/apatch/` hold
byte-exact upstream trees at pinned commits. omniroot changes nothing inside
them without recording it in `vendor/PATCHES.md`. The integration point is our
own supervisor (`userspace/omnirootd/`), which starts each daemon and composes
their state into the merged view.

**Why this works at all — the daemons do not collide:**

| Layer | Daemon | State | Intercepts via |
|---|---|---|---|
| `mount` | magiskd | `/data/adb/magisk` | overlayfs / bind mounts |
| `grants` | ksud | `/data/adb/ksu` | syscall tracepoints, kprobes, LSM |
| `kernel` | apd | `/data/adb/ap` | kernel text inline hooks |

`/data/adb/modules` is shared by convention — Magisk and APatch already both read
it, KernelSU adopted the same format. **The module-ecosystem merge required no
code change**, because upstream already agreed on it.

On the kernel side the two hooks coexist because they are different mechanisms:
KernelSU registers tracepoint/kprobe callbacks, APatch rewrites call sites.

**Consequences:**
- Upgrading an upstream is `diff` + re-apply patches + `scripts/test.sh`, not a
  hand-merge across three forks.
- Attribution survives mechanically: every vendored file keeps its own header.
- The kernel-side composition is **unproven and stays unproven here** — it needs
  a kernel tree, the Android NDK and real hardware. `docs/scope.md` keeps that
  honest rather than claiming a merge we cannot boot.
- The repo grows by ~26 MB of vendored source. That is the cost of shipping real
  code instead of a lookalike.
