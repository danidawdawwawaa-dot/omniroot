# Temporary-root loaders + Root Radar Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a temporary-root loader table (GhostLock, Shark, DFRoot, DirtyFrag, Magpie), a root-path planner, a Root Radar screen and a Proof-of-Root score, with full `engines.py` ↔ `Secure.kt` parity.

**Architecture:** The Python engine owns the data and the decision tables; the Kotlin mirror reproduces both field-for-field; the daemon exposes them as `loader` subcommands; the app renders them; the suite pins all of it.

**Tech Stack:** Python 3 (stdlib only), Kotlin/Compose (no compiler on this machine: structural checks + daemon contract tests), bash test harness.

**Spec:** `docs/superpowers/specs/2026-12-20-temporary-root-radar-design.md`

## Global Constraints

- Every `TEMPORARY_ROOT` entry has `label`, `cve`, `kernel_min`, `kernel_max`, `needs`, `gives`, `modules_after`, `persistent`, `risk`, `source`.
- `available` is tri-state: True / False / None (unknown) — never collapse unknown into False.
- Kernel ranges compare on `(major, minor)`. The tablet's kernel 4.9 must match no temporary-root method.
- Kotlin mirror must contain the same method ids and the same kernel ranges as the Python table.
- README's check count must match what `scripts/test.sh` actually runs.

## Review Focus

- A device whose kernel is exactly at a range edge (5.10.0, 6.12.x) must be included, 6.13 excluded.
- An empty kernel string (facts not gathered) must give `available = None`, not False.
- A locked bootloader must rank the boot-image paths below a temporary exploit.
- `root_score` must never exceed 100 even when facts are excessive.
- The daemon `loader` command must still answer when `/proc/version` or props are unreadable.

---

### Task 1: `TEMPORARY_ROOT` + `ROOT_PATHS` + `loader_plan` in `engines.py`

**Files:**
- Modify: `userspace/kernistd/engines.py`
- Test: `scripts/test.sh` (new `== root paths ==` section)

**Interfaces:**
- Produces: `TEMPORARY_ROOT: dict[str, dict]`, `ROOT_PATHS: tuple[str, ...]`, `loader_plan(kernel="", patch="", soc="", unlocked=None, methods=()) -> dict`, `_kmajmin(release) -> tuple[int, int] | None`.

- [ ] **Step 1: Write the failing test** (in `scripts/test.sh`)

```bash
echo "== root paths =="
check "every temporary-root method is complete" "python3 -c '
import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines
req=(\"label\",\"cve\",\"kernel_min\",\"kernel_max\",\"needs\",\"gives\",\"modules_after\",\"persistent\",\"risk\",\"source\")
sys.exit(0 if engines.TEMPORARY_ROOT and all(all(k in e for k in req) for e in engines.TEMPORARY_ROOT.values()) else 1)'"
eq "5.10 locked -> ghostlock best" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;print(engines.loader_plan(kernel=\"5.10.236\",unlocked=False)[\"plan\"][0][\"method\"])')" ghostlock
eq "unlocked 5.10 -> boot-image path best" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;print(engines.loader_plan(kernel=\"5.10.236\",unlocked=True)[\"plan\"][0][\"method\"])')" magisk
eq "kernel 4.9 -> no temporary method fits" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;print(sum(1 for r in engines.loader_plan(kernel=\"4.9.190\")[\"plan\"] if r[\"available\"] and r[\"kind\"]==\"temporary\"))')" 0
eq "empty kernel -> unknown, not false" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;print({r[\"available\"] for r in engines.loader_plan()[\"plan\"] if r[\"kind\"]==\"temporary\"})')" "{None}"
eq "6.12 edge included" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;print(next(r[\"available\"] for r in engines.loader_plan(kernel=\"6.12.1\")[\"plan\"] if r[\"method\"]==\"ghostlock\"))')" True
eq "6.13 excluded" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;print(next(r[\"available\"] for r in engines.loader_plan(kernel=\"6.13.0\")[\"plan\"] if r[\"method\"]==\"ghostlock\"))')" False
```

- [ ] **Step 2: Run to verify it fails**

Run: `bash scripts/test.sh 2>&1 | rg -A3 '== root paths'`
Expected: FAIL (`engines.TEMPORARY_ROOT` missing).

- [ ] **Step 3: Implement** in `engines.py` right after `MANAGER_IDENTITY`

```python
TEMPORARY_ROOT = { ... }   # per spec, five methods
ROOT_PATHS = ("magisk", "kernelsu", "apatch") + tuple(TEMPORARY_ROOT)

def _kmajmin(release):
    """(major, minor) from a kernel release string, or None when it says nothing."""

def loader_plan(kernel="", patch="", soc="", unlocked=None, methods=()):
    """Rank every root path for this device. `available` is tri-state."""
```

Rules: a temporary method is `available=True` only when `_kmajmin(kernel)` is inside
`[kernel_min, kernel_max]`; `None` when the kernel is unparsable; `False` outside the
range. The boot-image paths are `available=True` only when `unlocked is True`. Sort
key: (available is True) desc, (kind == "temporary" and not unlocked) desc, risk asc.
Include `kind` ("boot-image" | "temporary") on every row.

- [ ] **Step 4: Run the tests** `bash scripts/test.sh 2>&1 | rg -A3 '== root paths'` → all pass.
- [ ] **Step 5: Commit** `git add userspace/kernistd/engines.py scripts/test.sh && git commit -m "engines: temporary-root loader table and root-path planner"`

---

### Task 2: `root_score` in `engines.py`

**Files:** Modify `userspace/kernistd/engines.py`; Test `scripts/test.sh`.

**Interfaces:** Produces `ROOT_SCORE_CHECKS: dict[str, dict]` and `root_score(facts) -> dict` with `{"score", "grade", "checks": [{check, ok, points, max, detail, fix}], "gaps", "max"}`.

- [ ] **Step 1: Failing test**

```bash
eq "score is bounded" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;s=engines.root_score({\"bootloader\":\"unlocked\",\"selinux\":\"enforcing\"});print(0<=s[\"score\"]<=100)')" True
eq "score names gaps" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;s=engines.root_score({});print(bool(s[\"gaps\"]))')" True
eq "perfect facts -> 100" "$(python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;f={k:v[\"good\"] for k,v in engines.ROOT_SCORE_CHECKS.items()};print(engines.root_score(f)[\"score\"])')" 100
```

- [ ] **Step 2: Verify it fails.**
- [ ] **Step 3: Implement**: checks = bootloader, verified_boot, selinux, su, manager, modules, integrity, patch; each has `max`, `good` (the fact value that earns the points), and `fix`.
- [ ] **Step 4: Verify it passes.**
- [ ] **Step 5: Commit.**

---

### Task 3: daemon `loader` subcommand

**Files:** Modify `userspace/kernistd/kernistd.py`; Test `scripts/check-contract.py`.

**Interfaces:** Consumes `loader_plan`, `root_score`. Produces `loader status` JSON `{device:{kernel,patch,soc,unlocked}, plan:[...], score:{...}}` and `loader compat METHOD`.

- [ ] **Step 1: Failing test** in `check-contract.py`: `need(daemon(state, "loader"), "device", "plan", "score", ctx="loader")` and `need(daemon(state, "loader")["device"], "kernel", "unlocked", ctx="loader.device")`.
- [ ] **Step 2: Verify it fails** (`python3 scripts/check-contract.py`).
- [ ] **Step 3: Implement**: device facts from `os.uname().release`, props via `engines._prop`, `ro.boot.verifiedbootstate` for the bootloader.
- [ ] **Step 4: Verify it passes.**
- [ ] **Step 5: Commit.**

---

### Task 4: `Secure.kt` mirror

**Files:** Modify `manager/app/src/main/java/dev/kernist/manager/core/Secure.kt`; Test `scripts/test.sh` (mirror check) + `scripts/check-kotlin.py`.

**Interfaces:** Consumes the Python table via the mirror test. Produces `TEMPORARY_ROOT: Map<String, Map<String, Any?>>`, `ROOT_PATHS: List<String>`, `loaderPlan(...)`, `rootScore(...)`.

- [ ] **Step 1: Failing test** in `test.sh`: the method ids and kernel ranges must appear verbatim in both files.

```bash
eq "kotlin mirror has every temporary-root method" "$(python3 - <<'PY'
import sys; sys.path.insert(0, "userspace/kernistd"); import engines
kt = open("manager/app/src/main/java/dev/kernist/manager/core/Secure.kt").read()
print(all('"%s"' % m in kt for m in engines.TEMPORARY_ROOT))
PY
)" True
```

- [ ] **Step 2: Verify it fails.**
- [ ] **Step 3: Implement** the mirror in `Secure.kt` next to `MANAGER_IDENTITY`, same comments style.
- [ ] **Step 4: Verify it passes** + `python3 scripts/check-kotlin.py`.
- [ ] **Step 5: Commit.**

---

### Task 5: `KernistClient` + Root Radar screen

**Files:** Modify `manager/app/src/main/java/dev/kernist/manager/KernistClient.kt`, `manager/app/src/main/java/dev/kernist/manager/ui/PowerScreens.kt` (or new `RootRadarScreen.kt`), `manager/app/src/main/java/dev/kernist/manager/MainActivity.kt`; Test `scripts/check-kotlin.py`.

**Interfaces:** Consumes `loader status` JSON. Produces `data class RootPath(...)`, `data class RootRadar(device, plan, score)`, `suspend fun rootRadar(): RootRadar`, `@Composable fun RootRadarScreen(...)`.

- [ ] **Step 1: Failing test**: `check-kotlin.py` fails on the new `Destination` without a screen (it checks that pairing).
- [ ] **Step 2: Verify it fails.**
- [ ] **Step 3: Implement** client parsing + screen (device card, score, ranked list with chips) + destination wiring.
- [ ] **Step 4: Verify** `python3 scripts/check-kotlin.py` and `bash scripts/test.sh`.
- [ ] **Step 5: Commit.**

---

### Task 6: docs + README count

**Files:** Create `docs/root-paths.md`; Modify `README.md`.

- [ ] **Step 1: Write `docs/root-paths.md`** (methods, CVEs, ranges, risk, honest limits, how Kernist ranks).
- [ ] **Step 2: Update the README check count** to the real number.
- [ ] **Step 3: Full run** `bash scripts/test.sh` → all pass, count matches README.
- [ ] **Step 4: Commit.**
