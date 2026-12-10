# KERNIST — design

> Working name. A root solution that takes the best of **Magisk**, **KernelSU**
> and **APatch** and makes them one coherent thing instead of three forks that
> all fight over `/data/adb`.

Status: architecture + working userspace/patch tooling. Kernel-side (KPM, SUSFS)
is specified, not compiled — see `docs/scope.md`.

---

## 1. Why a merge is possible at all

All three already agree on the boring half:

| Shared already | Where it comes from |
|---|---|
| module ZIP format | Magisk's format, adopted by all three |
| `/data/adb/modules` | Magisk, adopted by KernelSU + APatch |
| `post-fs-data.sh`, `service.sh`, `system.prop`, `sepolicy.rule` | Magisk's module contract |
| `sepolicy.rule` / magiskpolicy | Magisk, APatch imports magiskpolicy directly |
| module disable/remove flag files | Magisk convention |

So the module *ecosystem* is the same. What differs is **where root is enforced**
and **how module files get mounted**. That is the whole design space.

| | Magisk | KernelSU | APatch |
|---|---|---|---|
| Root enforcement | userspace daemon (`magiskd`) | in-kernel (App Profile, UID/GID/caps/SELinux per app) | in-kernel (KernelPatch SuperCall + SuperKey) |
| Needs kernel source | no | GKI 5.10+; below that you build it | no (`CONFIG_KALLSYMS=y`, ARM64 3.18–6.12) |
| Needs only stock `boot.img` | yes | no (LKM patches init_boot) | yes |
| Module mounting | Magisk does it (magic mount) | metamodule (meta-overlayfs / Mountify) | OverlayFS, metamodule since 11219 |
| Zygisk | built in | module (ReZygisk / NeoZygisk / Zygisk Next) | module (same) |
| Kernel modules | no | no (SukiSU Ultra fork adds KPM) | yes (KPM: inline + syscall-table hooks) |
| Hiding | DenyList + modules | per-app unmount, strongest by default | "Exclude modifications" |
| SUSFS | no | KSUN / SukiSU-Ultra | no (ZygiskNext-based instead) |
| Range | any kernel, Android 7+ | GKI 5.10 → 6.18 | ARM64 3.18 → 6.12 |
| Kill switch | uninstall app | "uninstall temporarily" until reboot | not documented |

Kernel of record: Magisk v31.1 (25 Oct 2026), KernelSU v3.3.1 (12 Oct 2026),
APatch build 11282 (15 Oct 2026).

## 2. What is actually best in each (the picking part)

**Take from Magisk**
1. **The module ecosystem and its mount engine.** Magic mount works without a
   metamodule, which is why "install module, it works" is only true on Magisk.
2. **Built-in Zygisk.** Nobody else has it; everyone else makes the user install
   ReZygisk/NeoZygisk first. That single step is the biggest onboarding cliff.
3. **Install-from-app, patch-any-image ergonomics.** You point it at a
   `boot.img`/`init_boot.img`/`vendor_boot.img`/recovery image and it just works.
4. **Reversibility.** Never touches the system partition; uninstall is clean.

**Take from KernelSU**
1. **Per-app App Profile enforced in-kernel** — UID, GID, groups, capabilities,
   SELinux context per root app. This is the correct security model: it does not
   rely on the root app behaving.
2. **Root invisible to non-granted apps by construction** (not by hiding heuristics).
3. **LKM mode** — load a module into the stock kernel instead of replacing it;
   keeps OTA-friendliness (install to inactive slot).
4. **The manager UX** and superuser/app-profile screens are the best of the three.

**Take from APatch**
1. **No kernel source required.** Patch the kernel binary inside `boot.img`
   (KernelPatch). This is what makes kernel-level root possible on old/non-GKI
   ARM64 phones at all.
2. **KPM** — kernel-space modules with inline and syscall-table hooks, running in
   the *kernel* rather than userspace. Real capability Magisk structurally cannot
   have.
3. **SELinux bypass without modifying SELinux context** — lets an app's own thread
   be rooted with no `libsu` + IPC round-trip.
4. **Wide kernel range 3.18 → 6.12** with only a stock boot image.

**Reject**
- **SuperKey**. APatch's own README says a weak or leaked key hands over the
  device, and it is more privileged than root. Our design replaces it with a
  per-boot ephemeral secret held in kernel memory, handed to the manager over the
  existing authenticated channel — no user-chosen key, nothing to leak or
  screenshot. (`docs/decisions.md` ADR-004)
- **Three separate daemons.** Identity is unified: one `kernistd`, one state dir,
  one grant database. (`ADR-001`)
- **Metamodule as a prerequisite.** Mounting is built in, so the "install a
  metamodule before modules work" step disappears. (`ADR-002`)

## 3. The merged architecture

```
                       ┌──────────────────────────────┐
   manager app  ◄──────┤  one auth channel (binder)   │
   (Kotlin/Compose)     └──────────────┬───────────────┘
                                       │
   ┌───────────────────────────────────▼───────────────────────────────────┐
   │  kernistd  (single userspace daemon, replaces magiskd)               │
   │   • grant database        • module lifecycle        • image patcher   │
   │   • Zygisk loader         • Metamodule-free mount engine              │
   └───────┬──────────────────────────────────────┬────────────────────────┘
           │                                      │
   ┌───────▼────────┐                    ┌────────▼───────────────────────┐
   │ kernel side    │                    │ boot image                     │
   │ (choose ONE    │                    │  ramdisk: Magisk-style init    │
   │  backend)      │                    │  kernel : KernelPatch (APatch) │
   │ a) App Profile │                    │  → both can be present, the    │
   │    hooks (KSU) │                    │    backend picks at boot       │
   │ b) KernelPatch │                    └────────────────────────────────┘
   │    (APatch)    │
   └───────┬────────┘
           │
   ┌───────▼──────────────────────────────────────────┐
   │ KPM / SUSFS slot  (kernel modules, optional)     │
   └──────────────────────────────────────────────────┘
```

**Three backends, one contract.** The daemon talks to whichever enforcement
backend the device can support, chosen at boot:

| Backend | When it is selected |
|---|---|
| `app_profile` | GKI kernel 5.10–6.18, LKM available → KernelSU-style in-kernel per-app control (best) |
| `kernelpatch` | ARM64 3.18–6.12, `CONFIG_KALLSYMS=y`, no kernel source → APatch-style binary patch (widest) |
| `userspace` | anything else → Magisk-style daemon-only enforcement (fallback, always works) |

This is the actual innovation and the reason the merge is worth doing: **the
module system, grant database, manager and mount engine are shared; only the
privilege backend is a swappable plugin.** Today you pick a project; here you
pick a backend on the same project.

Consequence: a Magisk-only module, a KernelSU App Profile and an APatch KPM can
all be installed and configured from the same manager, and migrating from one
backend to another does not lose modules or grants.

## 4. Feature provenance table

Columns: **Domain** is the capability domain of ADR-010 (`grants`, `kernel`,
`mount`); **Engine** is the vendored upstream that implements it. The legacy
names `app_profile` / `kernelpatch` / `userspace` still appear in the JSON
contract and are accepted as aliases, but they no longer name an exclusive
choice — see ADR-008 and ADR-010.

| Feature | Domain | Engine | Notes |
|---|---|---|---|
| module ZIP + dir contract | `mount` | Magisk | unchanged, adopted; KernelSU and APatch already read it |
| built-in mount engine | `mount` | Magisk | no metamodule needed |
| per-app UID/GID/caps/SELinux | `grants` | KernelSU | kernel-enforced |
| LKM (stock kernel kept) | `grants` | KernelSU | OTA: install to inactive slot |
| kernel binary patch, no source | `kernel` | APatch | needs `CONFIG_KALLSYMS=y` |
| KPM (inline + syscall hooks) | `kernel` (+`grants` via KPM bridge) | APatch | kernel-space trust boundary |
| SELinux bypass (no context edit) | `kernel` | APatch | thread-level root |
| built-in Zygisk | `mount` | Magisk | nobody else has it |
| SUSFS | `grants` | KSUN / SukiSU-Ultra | kernel-side, see scope |
| per-app module unmount | `mount` | KernelSU | stronger default than DenyList |
| kill switch (unroot until reboot) | `grants` | KernelSU | "uninstall temporarily" |
| install to inactive slot after OTA | `grants` | KernelSU | |
| deny/hide list | all three, unified | Magisk DenyList + KernelSU umount + module hook | one checklist, 6 vectors, 4 profiles (ADR-010) |
| single ephemeral auth | all | **new** | one HMAC superkey replaces APatch's SuperKey (ADR-004) |

## 5. Repo layout

```
kernist/
  docs/          design.md (this), decisions.md, scope.md, merging.md
  patch/         Python: image patcher + backend detection (runs on PC, no device)
  userspace/     kernistd: grants, modules, mount engine (Python reference impl)
  manager/       Kotlin/Compose manager skeleton (app profile + module UI)
  kernel/        KPM/SUSFS slot: headers, contract, build notes (not compiled)
  modules/       module template + converter
  scripts/       build, test, package
  toolchain/     setup notes for NDK/aarch64 cross-compiler
```

## 6. What runs today vs what does not

| Runs here, now | Needs a device / NDK |
|---|---|
| `patch/kernist-patch` — inspect + patch a real `boot.img`, detect backend | flashing it |
| `userspace/kernistd` — grant DB, module install/enable/remove, mount plan | mounting on a real Android |
| `modules/` template + converter (Magisk/KSU/APatch → kernist) | installing on device |
| `scripts/test.sh` — end-to-end on a synthetic boot image | on-device integration |
| `manager/` Kotlin skeleton | requires Gradle+NDK build |
| `kernel/` KPM contract + SUSFS integration notes | requires kernel tree |

Honest completion estimate for a *real device-booting* release: 6–12 months for
one experienced Android root developer, because the KernelPatch and SUSFS parts
are kernel C with per-device fragility. Everything in the left column is what
makes that work tractable, and it is what exists after this session.
