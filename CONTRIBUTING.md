# Contributing

Small project, one rule: **everything here is verified without a device, or it
is written down as not done.** No claim in the README should be unbacked by a
command you can run.

## Before you open a PR

```bash
./scripts/test.sh            # 64 checks, no downloads
COMPILE=1 ./scripts/test.sh  # 64 checks, also really compiles the app
./scripts/build-apk.sh       # produces a signed APK
```

On a machine with the Android SDK instead:

```bash
cd manager && ./gradlew :app:assembleDebug
```

## What is wanted

- **The kernel backend.** This is 90% of the remaining work and why there is no
  flashable image. `docs/scope.md` lists the six steps and the honest estimate.
  If you have rooted a GKI device before, this is the interesting part.
- **`aarch64` testing of `omnirootd`** on a real `/data/adb/omniroot`, including
  what happens when the state directory is full or the SELinux context is wrong.
- **Module repository shapes** that `store.py` does not parse yet. Send the
  `modules.json` and the expected result, not just "it broke".
- **More icons** in `ui/OmniIcons.kt` — paste the real path data from
  github.com/google/material-design-icons. Do not add
  `material-icons-extended` back; it is 36 MB and D8 does not tree-shake it.

## What is not wanted

- **Re-adding `material-icons-extended` or `material-icons-core`.**
  `build-apk.sh` fails the build if they appear in the dex, and `test.sh` fails
  if they appear in Gradle. It was a 13 MB → 6.8 MB difference.
- **Loosening a check to make it pass.** Every check in `scripts/` was
  negative-tested: breaking the thing it checks makes it fail. If your change
  makes a check fail, the check is usually right.
- **New UI screens without a daemon command behind them.** The app renders what
  `omnirootd` emits; `scripts/check-contract.py` exists because a renamed JSON
  key silently renders as `0` instead of erroring.

## Style

- Kotlin: match the surrounding file. Compose, Material 3, `Modifier` last
  parameter, no ViewModels — state is `remember` + `runCatching`.
- Python: stdlib only in `userspace/` and `patch/`. They run as root on a phone;
  no pip dependencies.
- Shell: `set -uo pipefail`, `shellcheck` clean.
- Comments explain *why*, especially where the code looks wrong on purpose
  (overlay ordering, bootloop quarantine, the ephemeral key).

## Licence

GPL-3.0-or-later, except `kernel/` which is GPL-2.0-only to match the kernel.
By contributing you agree to that split.
