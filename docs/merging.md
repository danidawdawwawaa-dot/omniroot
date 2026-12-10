# Merging the three — the mechanical procedure

This is the part people get wrong when they "fork all three and merge". Doing it
with `git merge` across three unrelated trees produces thousands of conflicts and
a repo that builds nothing. The working procedure is **take one tree as the base,
then port the other two's capabilities as bounded subsystems**.

## Step 0 — pick the base
Use **KernelSU v3.3.1** as the base. Reasons: it has the best manager UX, the
cleanest module contract, and the App Profile security model; APatch's manager and
module code is already derived from it, so a KernelSU-shaped skeleton absorbs
APatch fastest.

## Step 1 — provenance, not merging
For each capability, port it as one of:
- **adopt** — copy the subsystem, keep its license header (module format, DenyList)
- **adapt** — same feature, different API (mount engine from Magisk → ADR-002)
- **replace** — reimplement on the new contract (SuperKey → ADR-004)
- **drop** — deliberately not carried (a second daemon)

The table in `docs/design.md` §4 is the checklist. Anything not in it is out of
scope for the first release.

## Step 2 — the seams that actually conflict
These are the four places where a naive merge breaks, and the decision for each:

1. **`/data/adb` ownership.** All three claim `/data/adb/magisk`, `ksu`, `ap`.
   → single `/data/adb/kernist` (ADR-001), with an import path for each legacy
   layout.
2. **Module mounting.** Magisk's magic mount vs KernelSU metamodule vs APatch
   OverlayFS. → built-in mount engine with per-mount-point auto-select
   (ADR-002); detect and defer to a metamodule if one exists.
3. **Root authorisation.** Magisk's `magiskd` socket, KernelSU's kernel
   `prctl`/netlink-ish path, APatch's SuperCall+SuperKey.
   → one `Backend` interface, three implementations (ADR-003); ephemeral secret
   instead of SuperKey (ADR-004). ADR-010 later collapsed this further: there is
   one authorisation gate (`kernistd` + superkey), not three daemon-specific ones.
4. **Zygisk.** Only Magisk has it; the others expect a module that hooks zygote.
   → in-core loader (ADR-005), same injection points Magisk uses.

**Update (ADR-010):** these four seams are now settled by one shape rather than
a protocol between three daemons. `kernistd` owns three capability domains
(`grants` ← KernelSU, `kernel` ← APatch, `mount` ← Magisk) and the upstreams are
engines behind that boundary. There is no coordination protocol to define,
because there is nothing to coordinate: one policy file, one authorisation gate,
one module store. Wherever this document says "three implementations", read
"three engines under one supervisor".

## Step 3 — what you do NOT port
- `magiskd` as a *separate* daemon (its responsibilities move into `kernistd`;
  ADR-010 makes this literal — Magisk is the `mount` engine, not a peer process)
- APatch's user-entered SuperKey (ADR-004)
- KernelSU's metamodule *requirement* (the metamodule stays supported, not required)
- Three separate grant databases, three update channels, three manager apps

## Step 4 — verification gates
A merge is done when, on one device:
1. all three legacy layouts import into `/data/adb/kernist` without loss
2. a Magisk-only module, a KernelSU App Profile and an APatch KPM all work
   simultaneously through one manager
3. switching backend (`userspace` → `app_profile`) keeps modules and grants
4. the inspector's backend prediction matches what actually gets enforced

Only gate 4 is testable without a device, and it is what `scripts/test.sh` checks.
