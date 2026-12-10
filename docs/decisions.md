# Decisions (ADRs)

## ADR-001 — One daemon, one state directory
**Context:** Magisk uses `magiskd` + `/data/adb/magisk`; KernelSU uses
`/data/adb/ksu`; APatch uses `/data/adb/ap`. Running a merged stack naively means
three daemons fighting over mount namespaces and `/data/adb`.
**Decision:** one process, `kernistd`, one state root `/data/adb/kernist`, with
`modules/`, `grants.db`, `omnipolicy` (compiled sepolicy), `backend` (selected
backend marker), `kpm/`.
**Consequence:** modules and grants survive a backend change. Migration from any
of the three is a one-shot import (`modules/convert.py`).

## ADR-002 — Mount engine built in, not a metamodule
**Context:** since KernelSU v3.0 and APatch 11219, module files under `/system`
are only mounted if a metamodule (meta-overlayfs, Mountify) is installed. That is
the single most common "my module doesn't work" failure on non-Magisk roots.
**Decision:** ship the mount engine in `kernistd`. OverlayFS where the kernel
allows it, bind-mount fallback otherwise; the choice is automatic per mount point.
**Consequence:** "install module → it works" holds on every backend. Users who
want a metamodule can still install one; ours steps aside if it detects one.

## ADR-003 — Backends are *layers*, not alternatives
**Status:** superseded by ADR-008 (*layer model*) and ADR-010 (*process shape*).
This heading is misleading: the "layers, not alternatives" framing is the
conclusion ADR-008 reached, while ADR-003 itself proposed the opposite — a
`Backend` interface where a device picks the best single implementation. Kept
because the mistake it records is the mistake most merged-root projects make.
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
replaced by `kernistd grant --pkg ... --signature ...`.

## ADR-005 — Zygisk in core, not a module
**Context:** every non-Magisk root makes the user install ReZygisk / NeoZygisk /
Zygisk Next before PlayIntegrityFork or most hiding modules work.
**Decision:** Zygisk injection lives in `kernistd` (loaded pre-`zygote` from the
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
`apatch`, `magisk`, `kernist`); the provider names who contributes the layer,
it is not a choice the user makes. `kernist` supplies the mount layer itself,
which is what removes the metamodule requirement (ADR-002).

The composed state is reported as a **mode**: `merged` (all three), `partial`
(some), `single` (one), `none`. `kernistd backend get` still prints one string —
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
byte-exact upstream trees at pinned commits. kernist changes nothing inside
them without recording it in `vendor/PATCHES.md`. The integration point is our
own supervisor (`userspace/kernistd/`).

> **Amended by ADR-010.** This originally read "which starts each daemon and
> composes their state into the merged view" — three peer processes. ADR-010
> replaced that: the upstreams are *engines* behind the supervisor's three
> capability domains, not daemons to co-ordinate. Vendoring itself is unchanged.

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

## ADR-010 — One supervisor owning three capability domains
**Status:** accepted. Supersedes the *process shape* of ADR-008 (not its layer
model); refines ADR-009 (still vendored, still not reimplemented).
**Context:** ADR-008/009 modelled the three upstreams as three **peer daemons**
that a supervisor started and whose state it stitched together. That shape has
three problems, and only the third is cosmetic:

1. **Three sources of truth.** Each daemon keeps its own policy file. "Is this
   app hidden?" has no single answer — it depends which daemon you ask, and they
   can disagree. KernelSU's umount, Zygisk's DenyList and magiskhide each hide a
   *different subset* of the same mechanisms.
2. **Three trust boundaries.** Every privileged request has to be authorised
   three times, by three daemons, each with its own idea of who the caller is.
3. **Duplicated mechanism.** All three implement mount interception, process
   enumeration and property spoofing. Three implementations of the same thing,
   each with its own leak.

**Decision:** one supervisor process (`kernistd`) owns three **capability
domains**, and the upstreams are **engines** that implement a domain rather than
peers to co-ordinate:

| Domain | Owns | Engine (vendored) |
|---|---|---|
| `grants` | who a uid is allowed to be | KernelSU |
| `kernel` | getting code into the kernel | APatch |
| `mount` | what a process sees on its filesystem | Magisk |

The user-facing consequence is that three previously separate things become one:

- **One policy.** Hiding is a single checklist over six named vectors
  (`mounts`, `maps`, `procs`, `packages`, `props`, `syscalls`) with four named
  profiles (`none`, `denylist`, `strict`, `maximum`) instead of three
  overlapping deny-lists. `userspace/kernistd/engines.py` computes the plan;
  there is no second place it can disagree with.
- **One authorisation.** ADR-004's superkey is now the single gate: HMAC-SHA256
  over the request body, per-boot key, with a `key_id` fingerprint so "wrong
  signature" and "different key" are distinguishable errors.
- **One module ecosystem.** `module.prop` is the required file; `module_ok()`
  accepts CRLF/BOM (Windows-authored zips) and rejects traversal in `id`
  (`id=../../etc` produced `//etc` before it was whitelisted).

**Consequences:**
- An engine that is absent is **dropped, never emulated**. `_engine_caps()` only
  claims `mount` when a module store exists *and* `os.geteuid() == 0`; on a
  non-root invocation it reports the capability as unavailable rather than
  pretending.
- A hiding profile with an empty denylist is explicitly **not enforcement**. The
  status JSON carries a separate `enforcing` boolean for exactly this reason, and
  the UI says "a profile without targets is a setting, not enforcement" rather
  than showing a green tick.
- The key file is `0600` in a `0700` directory, written atomically. `/dev` is not
  writable without root, so on stock devices the key falls back to the state
  directory; `info()` reports `location: "disk"` instead of claiming tmpfs.
- The *kernel* half of the merge is still unbuilt (ADR-006). This ADR is about
  the userspace shape that can be built and tested today.
