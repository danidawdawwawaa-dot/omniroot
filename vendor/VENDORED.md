# Vendored upstream trees

omniroot merges three upstream projects. It does **not** reimplement them —
their code lives here, verbatim, at a pinned commit. `vendor/` is upstream code;
everything outside it is ours.

| Directory | Upstream | Branch | Commit | Licence |
|---|---|---|---|---|
| `vendor/magisk/` | [topjohnwu/Magisk](https://github.com/topjohnwu/Magisk) | `master` | `a212cd92b74174f87c720ff849461a90943b382f` | GPL-3.0 |
| `vendor/kernelsu/` | [tiann/KernelSU](https://github.com/tiann/KernelSU) | `main` | `a8beee035fe89e5a32c825fb33c75a578e68a980` | GPL-3.0 (kernel: GPL-2.0) |
| `vendor/apatch/` | [bmax121/APatch](https://github.com/bmax121/APatch) | `main` | `3508698afe90ac73823b9b56a56170f1cf658a3f` | GPL-3.0 |

Every upstream file keeps its own copyright header and its own `LICENSE`. Those
licences are not overridden by omniroot's — a combined work under GPL-3.0 stays
GPL-3.0, which is what omniroot's `LICENSE` already says.

## Why vendor instead of fork

Forking per upstream means three repos drifting three ways, and a "merge" that
is really a rewrite drifting a fourth. Vendoring keeps upstream code byte-exact:

- **Upgrade is `git diff`**, not a hand-merge: replace the tree, re-apply the
  patches listed below, re-run `scripts/test.sh`.
- **Attribution is mechanical** — every file still says who wrote it.
- **The merge surface is explicit.** Everything omniroot actually changes is in
  `vendor/PATCHES.md`, not scattered through 1,642 files.

## The merge surface

The three daemons do not collide because they claim different state, and this is
the whole reason a merged stack is possible:

| Layer | Daemon | State directory | Intercepts via |
|---|---|---|---|
| `mount` | `magiskd` (`vendor/magisk/native`) | `/data/adb/magisk` + `/data/adb/modules` | overlayfs/bind mounts |
| `grants` | `ksud` (`vendor/kernelsu/userspace/ksud`) | `/data/adb/ksu` | syscall tracepoints + kprobes + LSM |
| `kernel` | `apd` (`vendor/apatch/apd`) | `/data/adb/ap` | kernel text inline hooks at kallsyms symbols |

`/data/adb/modules` is **shared** — Magisk and APatch already both read it, and
KernelSU adopted the same format. That shared directory is the ecosystem merge,
and it needed no code change at all.

The kernel-side hooks genuinely coexist: KernelSU adds tracepoint/kprobe
callbacks, APatch rewrites call sites. Different mechanisms, different bytes.

## Updating

```bash
# bump one upstream
git -C /tmp/up/Magisk fetch && git -C /tmp/up/Magisk checkout <sha>
rsync -a --delete --exclude .git /tmp/up/Magisk/ vendor/magisk/
# re-apply patches, then prove nothing broke
bash scripts/test.sh
```

Never edit `vendor/` in place without recording the change in
`vendor/PATCHES.md`; otherwise the next upgrade silently drops it.
