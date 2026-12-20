Debug-signed manager APK, built by `scripts/build-apk.sh` with no Android SDK
(aapt2 -> kotlinc + Compose -> d8 -> zipalign -> apksigner).

**What works on a stock, unrooted phone** (verified on-device, API 31 x86_64):

- **Boot image** - import a `boot.img` through the system file picker, inspect its
  header (v0-v4, page size, kernel, ramdisk compression, checksum), see the plan,
  patch it and verify the result. The patch never writes over your input: the
  output is `patched-<name>.img` beside it. Header v0-v4 and gzip/supported
  ramdisks. The app's engine and the CLI's Python engine produce **byte-identical**
  images, and that is tested both ways.
- **Superkey** - the request-authorisation secret: HMAC-SHA256, per-boot, never
  shown. Sign a body, verify it, and watch the same signature get rejected when
  the body changes. Rotate invalidates everything signed before it.
- **Hiding** - one checklist over six vectors with four profiles, instead of
  three overlapping deny-lists. A profile with no targets is reported as *not
  enforcement*, because that is what it is.
- **Per-app** - one row per installed app with its icon, root, hidden and a
  computed verdict, a Games filter, a protected/games/total status line, a
  one-tap Protect and Protect-all-games that set the strongest profile and deny
  the app in one action. A partial hide names the vectors it still leaks instead
  of saying "partial".
- **Diagnostics** - run the daemon's end-to-end self-test from Settings; the raw
  per-check report is shown, and the built-in engine says SKIP rather than
  printing a canned pass.
- **Activity** - the audit trail filters cover every event kind the daemon emits,
  enforced by a check so a new kind cannot ship unfilterable.
- **Modules** - install a module zip through the system file picker, enable or
  disable it, and uninstall it. `module.prop` is read and validated as the other
  managers read it, and an archive that escapes its staging directory is refused.
- **Apps** - grant root to a package by name. The uid is resolved from
  PackageManager rather than typed, because a grant to a uid the package does not
  run as would be a silent no-op.
- **Navigation** - the drawer scrolls, so every screen (Settings included) is
  reachable on short screens and in landscape.
- **Root Radar** - every way to root this device in one ranked list. Boot-image
  routes (Magisk, KernelSU, APatch) need an unlocked bootloader; temporary-root
  loaders (GhostLock CVE-2026-43499, Shark, DFRoot and DirtyFrag CVE-2026-43284,
  Magpie) work with it locked. Each row says whether it fits *this* kernel, and
  "I don't know" is shown as unknown, never as no. The same screen scores the
  current root 0-100 (bootloader, verified boot, SELinux, su, manager, modules,
  integrity, patch) and names every gap with its fix.

**What needs the `kernistd` daemon** (not in this APK): actually enforcing hiding,
mounting modules, and loading kernel payloads. Without it every screen says
`daemon not installed` rather than pretending, and the Status screen reports
`single` / `present, not enforced`.

There is no flashable boot image in this release - the kernel backend is the
remaining work, see `docs/scope.md`.

## Verifying this download

This APK is reproducible. Rebuild it from the tag and the bytes match:

```bash
git clone https://github.com/danidawdawwawaa-dot/omniroot && cd omniroot
git checkout @TAG@
./scripts/build-apk.sh
sha256sum dist/kernist-manager-debug.apk
# @SHA256@
```

Signed with a self-signed debug key, so sideload only:
`adb install kernist-manager-@VERSION@.apk`
