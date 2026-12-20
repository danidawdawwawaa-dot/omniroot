# Temporary-root loaders + Exploit Radar + Proof-of-Root Score

Date: 2026-12-20
Status: approved approach (A), design under review

## Intent and why

dani wants Kernist to be "100000000000000000000x better" with unique features, and
explicitly asked for **Shark**, **GhostLock** and **DFRoot** support. All three are
temporary-root exploits that give uid 0 on devices whose bootloader is *locked*, which
is exactly the situation where the existing Kernist paths (Magisk/KernelSU/APatch need
an unlocked bootloader + patched boot image) cannot help. Kernist cannot run those
exploits itself: they are external apps/CLIs, and running them is the user's decision
on the user's device. What Kernist *can* do better than anyone else is decide **which
root path fits this exact device**, explain the trade-offs, and keep the session that
follows the exploit organised.

## Goals

- A `temporary_root` table in `engines.py` describing every known temporary-root
  loader (GhostLock, Shark, DFRoot, DirtyFrag, Magpie) with kernel ranges, SoCs,
  what it needs, whether a manager can load modules after, risk, and where to get it.
- `loader_plan(kernel, patch, soc, unlocked, ...)` ranking every root path for a
  device (exploits + the classic unlocked-bootloader routes) with a fit reason.
- `root_score(facts)` giving a 0-100 root-quality/integrity score with per-check gaps
  and fixes.
- A **Root Radar** screen in the manager app: device fingerprint, ranked paths, the
  score with its gaps.
- Kernel-parity: the same table and decisions mirrored field-for-field in `Secure.kt`
  and pinned by `scripts/check-contract.py` + `scripts/test.sh`.

## Non-goals

- Shipping or executing any exploit. Kernist detects, ranks, explains, and hands off
  (open the exploit's page / copy the guide).
- Permanent root without a bootloader unlock for devices outside an exploit's range.
- Anything device-specific enough to break the honesty rules of this project: a
  method with an unknown kernel range says "unknown", not a guessed range.

## Anti-goals (would make this a failure even if it works)

- Telling a user an exploit will work when Kernist has not checked the kernel range.
- Showing a Root Radar entry as "available" without the device facts it depends on.
- Diverging from the Python table in the Kotlin mirror.

## Constraints

- `Secure.kt` ↔ `engines.py` parity; `scripts/test.sh` count in README must match.
- No Kotlin compiler on the machine: structure is checked by `check-kotlin.py`,
  behaviour by `check-contract.py` against the daemon.
- The tablet (Lenovo TB-X606F, kernel 4.9) must keep working; new screens degrade
  gracefully when the daemon lacks a command.

## Approaches considered

- **A (chosen)**: engine table + planner in Python, mirror in Kotlin, daemon CLI
  (`loader` subcommand), Radar screen, score function, docs.
- B: UI guides only, no detection. Fast but no device matching, no parity surface.
- C: integrate/execute the exploits. Rejected: external apps, and running them is the
  user's call on their device.

## Design (approach A)

### 1. `engines.py`

```python
TEMPORARY_ROOT = {
  "ghostlock": {
    "label": "GhostLock", "cve": "CVE-2026-43499", "vector": "rtmutex remove_waiter use-after-free",
    "kernel_min": "5.10", "kernel_max": "6.12", "soc": None,
    "needs": ["bootloader locked or unlocked", "matching kernel offsets"],
    "gives": "temporary uid 0", "modules_after": True, "persistent": False,
    "risk": "medium", "source": "github.com/YuKongA/ghostlock-app",
  },
  "shark": {...}, "dfroot": {...}, "dirtyfrag": {...}, "magpie": {...},
}

def loader_plan(kernel="", patch="", soc="", unlocked=None, methods=()): ...
def root_score(facts): ...
```

`loader_plan` walks a `ROOT_PATHS` table that includes the classic routes
(`unlocked_magisk`, `unlocked_kernelsu`, `unlocked_apatch`) plus each temporary-root
method, and returns rows `{method, label, available, fit, reason, needs_unlock, risk}`
sorted best-fit first. `available` is `True`/`False`/`None` (unknown) so the UI never
has to turn "I don't know" into "no".

`root_score(facts)` checks: bootloader state, verified boot / dm-verity, SELinux mode,
su reachable, manager installed, module loading works, Play Integrity verdict if given,
kernel patch recency. Each check is `{check, ok, points, max, detail, fix}` and the
total is the sum, capped at 100.

### 2. `kernistd.py`

- `loader [status]` → `{device: {kernel, patch, soc, unlocked}, plan: [...], score: {...}}`
  device facts come from `uname -r`, `ro.build.version.security_patch`,
  `ro.board.platform`, `ro.boot.verifiedbootstate`.
- `loader compat METHOD` → what the method needs vs what this device reports.

### 3. `Secure.kt` mirror

`TEMPORARY_ROOT` (as `Map<String, Map<String, Any?>>`), `ROOT_PATHS`, `loaderPlan()`
and `rootScore()` in the same decision-table style as `identityProbe`.

### 4. UI

`RootRadarScreen` in `PowerScreens.kt` (or its own file), wired in `MainActivity`'s
destinations. Shows:
- device card (kernel / patch / SoC / bootloader)
- score ring + gaps with fixes
- ranked path list: best first, chip per row (`best fit`, `unlocked bootloader`, `locked`, `unknown`)

### 5. Docs and tests

- `docs/root-paths.md`: every method, its CVE, ranges, risk and honest limits.
- `scripts/test.sh`: new checks for the table (every entry has kernel_min/max, source,
  risk), `loader_plan` on a handful of device shapes (5.10 locked → GhostLock first;
  unlocked → boot-image path first; kernel 4.9 → no temporary method claims support),
  and `root_score` bounds.
- `scripts/check-contract.py`: `loader` output fields that `KernistClient` parses.
- `README.md`: update the check count.

## Open questions

- None blocking: the source URLs for Shark are chosen as the XDA/Telegram guide since
  it has no single canonical repo; the table's `source` field says so.
