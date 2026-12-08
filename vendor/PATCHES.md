# Patches applied to vendored upstream

`vendor/` is upstream code. Any change omniroot makes to it is listed here, with
the reason, so an upgrade cannot silently lose it.

Format: **file** — what changed — why. Upstream-neutral changes are preferred:
if it can be done in a wrapper, do it in a wrapper instead.

## Status

_No patches applied yet._ The trees are currently byte-exact clones at the
commits in `VENDORED.md`.

## How the merge is meant to work

The merged stack does not need upstream edits to coexist, because the three
daemons already claim disjoint state:

- `/data/adb/magisk` — magiskd
- `/data/adb/ksu` — ksud
- `/data/adb/ap` — apd
- `/data/adb/modules` — **shared by convention**, which is the ecosystem merge

So the integration point is `userspace/omnirootd/`, our own supervisor, not the
vendored trees. It starts each daemon, reads each one's state, and composes the
merged view (`backends.py`). That keeps `vendor/` replaceable.

## Things that will need a patch, when we get to the kernel side

Recorded here now so they are not discovered late:

1. **`vendor/kernelsu/kernel/` + `vendor/apatch/`** — both hook the kernel, at
   different offsets and via different mechanisms (tracepoints/kprobes vs inline
   text patching). Composability has to be proven per kernel version on real
   hardware; it cannot be proven by reading code.
2. **Symbol collisions** — both may export identically named globals. The fix is
   prefixing one side's symbol table, which is a real patch, not a build flag.
3. **Boot ordering** — `apd` must load before `ksud` hooks, because ksud probes
   symbols that apd's KPM machinery may relocate.

None of these are written yet because none can be written without a kernel tree,
the Android NDK, and a device to boot the result. See `docs/scope.md`.
