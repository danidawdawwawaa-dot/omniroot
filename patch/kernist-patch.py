#!/usr/bin/env python3
"""kernist-patch - inspect and patch an Android boot image, pick a backend.

Runs on a normal PC: no device, no NDK, no magiskboot required.

  kernist-patch inspect boot.img
  kernist-patch plan    boot.img
  kernist-patch patch   boot.img -o out.img
  kernist-patch verify  out.img

Supports Android boot image header v0/v1/v2 (2048-byte pages) and v3/v4
(4096-byte pages). Parsing is byte-exact; patching appends a cpio entry to the
ramdisk and repacks, which is what a real patcher must do before adding a
KernelPatch/KPM payload.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import struct
import sys
import zlib

MAGIC_V0 = b"ANDROID!"
VENDOR_MAGIC_V3 = b"VNDRBOOT"
CPIO_MAGIC = b"070701"

APP_PROFILE = "app_profile"  # KernelSU model: in-kernel per-app control
KERNELPATCH = "kernelpatch"  # APatch model: kernel binary patch
USERSPACE = "userspace"  # Magisk model: daemon-only enforcement

KSU_MAX = (6, 18)  # KernelSU v3.3.1 prebuilt LKMs
KP_MIN, KP_MAX = (3, 18), (6, 12)  # KernelPatch / APatch build 11282
GKI_MIN = (5, 10)


def align(n, page):
    return (n + page - 1) // page * page


class BootImage:
    """Parsed Android boot image, header_version 0..4."""

    def __init__(self, raw):
        self.raw = raw
        self.size = len(raw)
        if len(raw) < 1700:
            raise ValueError("file too small to be a boot image (%d bytes)" % len(raw))
        if raw[:8] == VENDOR_MAGIC_V3:
            raise ValueError("vendor_boot image - not supported (no ramdisk to hook)")
        if raw[:8] != MAGIC_V0:
            raise ValueError("no ANDROID! magic - not an Android boot image")

        # v0/v1/v2 layout:
        #   0 magic, 8 kernel_size, 12 kernel_addr, 16 ramdisk_size,
        #   20 ramdisk_addr, 24 second_size, 28 second_addr, 32 tags_addr,
        #   36 page_size, 40 header_version, 44 os_version,
        #   48 name[16], 64 cmdline[512], 576 id[8], 608 extra_cmdline[1024] -> 1632
        # v1 adds recovery_dtbo_size@1632, recovery_dtbo_offset@1636, header_size@1644
        # v2 adds dtb_size@1648, dtb_addr@1656 -> 1660
        # v3/v4 (4096-byte pages):
        #   0 magic, 8 kernel_size, 12 ramdisk_size, 16 os_version,
        #   20 header_size, 24 reserved[4], 40 header_version, 44 cmdline[1536] -> 1584
        hv = struct.unpack_from("<I", raw, 40)[0]
        if hv not in (0, 1, 2, 3, 4):
            # v3+ accidentally left header_version zeroed: detect by page size
            ps = struct.unpack_from("<I", raw, 20)[0]
            if ps == 4096 and struct.unpack_from("<I", raw, 36)[0] == 0:
                hv = 3
        self.header_version = hv

        if hv in (3, 4):
            self.page_size = 4096
            (self.kernel_size,) = struct.unpack_from("<I", raw, 8)
            (self.ramdisk_size,) = struct.unpack_from("<I", raw, 12)
            (self.os_version,) = struct.unpack_from("<I", raw, 16)
            (self.header_size,) = struct.unpack_from("<I", raw, 20)
            self.second_size = 0
            self.recovery_dtbo_size = 0
            self._parse_v3()
        elif hv in (0, 1, 2):
            (self.kernel_size,) = struct.unpack_from("<I", raw, 8)
            (self.ramdisk_size,) = struct.unpack_from("<I", raw, 16)
            (self.second_size,) = struct.unpack_from("<I", raw, 24)
            (self.page_size,) = struct.unpack_from("<I", raw, 36)
            (self.os_version,) = struct.unpack_from("<I", raw, 44)
            if self.page_size not in (2048, 4096, 8192, 16384):
                raise ValueError("implausible page size %d" % self.page_size)
            if hv == 0:
                self.header_size = 1632
                self.recovery_dtbo_size = 0
            else:
                (self.recovery_dtbo_size,) = struct.unpack_from("<I", raw, 1632)
                (self.header_size,) = struct.unpack_from("<I", raw, 1644)
            self._parse_v0()
        else:
            raise ValueError("unrecognised header_version %d" % hv)

    def _parse_v0(self):
        p = self.page_size
        self.kernel_offset = p
        self.ramdisk_offset = p + align(self.kernel_size, p)
        self.second_offset = self.ramdisk_offset + align(self.ramdisk_size, p)
        end = self.second_offset + align(self.second_size, p)
        if self.header_version >= 1:
            (dtb_size,) = struct.unpack_from("<Q", self.raw, 1648)
            self.dtb_offset = end
            end += align(dtb_size, p)
            self.dtb_size = dtb_size
        else:
            self.dtb_offset, self.dtb_size = 0, 0
        self.bootconfig_offset = 0
        self.bootconfig_size = 0
        self.tail = self.raw[end:]

    def _parse_v3(self):
        # v3/v4: everything is 4096-aligned and the header is a single page.
        # [header page][kernel][ramdisk][bootconfig(v4)]
        p = 4096
        hv = self.header_version
        self.kernel_offset = p
        self.ramdisk_offset = p + align(self.kernel_size, p)
        end = self.ramdisk_offset + align(self.ramdisk_size, p)
        self.second_offset = self.second_size = 0
        self.dtb_offset, self.dtb_size = 0, 0
        if hv == 4:
            (bootconfig_size,) = struct.unpack_from("<I", self.raw, 1584)
            self.bootconfig_offset = end
            self.bootconfig_size = bootconfig_size
            end += align(bootconfig_size, p)
        else:
            self.bootconfig_offset = self.bootconfig_size = 0
        self.tail = self.raw[end:]

    # --- slices ---
    def kernel(self):
        return self.raw[self.kernel_offset : self.kernel_offset + self.kernel_size]

    def ramdisk(self):
        return self.raw[self.ramdisk_offset : self.ramdisk_offset + self.ramdisk_size]

    def info(self):
        return {
            "file": self.name if hasattr(self, "name") else None,
            "size": self.size,
            "header_version": self.header_version,
            "header_size": self.header_size,
            "page_size": self.page_size,
            "kernel_size": self.kernel_size,
            "ramdisk_size": self.ramdisk_size,
            "bootconfig_size": self.bootconfig_size,
            "tail_bytes": len(self.tail),
            "kernel_magic": self._kernel_desc(),
            "ramdisk_compression": self._ramdisk_comp(),
        }

    def _kernel_desc(self):
        k = self.kernel()
        if k[:2] == b"\x1f\x8b":
            return "gzip"
        if k[:4] == b"\xfd7zX" or k[:4] == b"\x5d\x00\x00\x80":
            return "lzma/xz-ish"
        if b"ARM\x64" in k[:0x40] or b"ARMd" in k[:0x40]:
            return "arm64 image header"
        if k[:4] == b"\x00\x00\xa0\xe1":
            return "arm32"
        if k[:2] == b"MZ":
            return "x86"
        if k[:4] == b"\x7fELF":
            return "ELF"
        return "unknown(%r)" % (k[:8],)

    def _ramdisk_comp(self):
        r = self.ramdisk()
        if not r:
            return "empty"
        if r[:2] == b"\x1f\x8b":
            return "gzip"
        if r[:4] == b"\x28\xb5\x2f\xfd":
            return "zstd"
        if r[:6] == b"\xfd7zXZ\x00":
            return "xz"
        if r[:4] == b"\x02\x21\x4c\x18":
            return "lz4-legacy"
        if r[:4] == b"\x04\x22\x4d\x18":
            return "lz4"
        if r[:3] == b"\x5d\x00\x00":
            return "lzma"
        if r[:6] == CPIO_MAGIC:
            return "uncompressed-cpio"
        return "unknown(%r)" % (r[:6],)


# ---------------------------------------------------------------- cpio handling


def decompress(data, comp):
    if comp == "gzip":
        return gzip.decompress(data)
    if comp == "uncompressed-cpio":
        return data
    if comp == "zstd":
        try:
            import zstandard

            return zstandard.ZstdDecompressor().decompress(data)
        except ImportError:
            raise SystemExit(
                "ramdisk is zstd (modern GKI); install python3-zstandard to patch it "
                "(`pip install --user zstandard`), or patch with magiskboot instead"
            )
    raise SystemExit("cannot decompress ramdisk: %s" % comp)


def compress(data, comp):
    if comp == "gzip":
        buf = io.BytesIO()
        with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as f:
            f.write(data)
        return buf.getvalue()
    if comp == "uncompressed-cpio":
        return data
    if comp == "zstd":
        try:
            import zstandard

            return zstandard.ZstdCompressor(level=19).compress(data)
        except ImportError:
            raise SystemExit("need python3-zstandard to recompress a zstd ramdisk")
    raise SystemExit("cannot recompress ramdisk: %s" % comp)


def cpio_iter(buf):
    """Yield (name, mode, data, header_offset, total_len) for each cpio entry."""
    off = 0
    n = len(buf)
    while off + 110 <= n:
        if buf[off : off + 6] != CPIO_MAGIC:
            raise ValueError("bad cpio magic at %d" % off)
        fields = []
        for i in range(13):
            s = buf[off + 6 + i * 8 : off + 6 + (i + 1) * 8]
            fields.append(int(s, 16))
        namesize, filesize = fields[11], fields[6]
        mode = fields[1]
        name_start = off + 110
        name = buf[name_start : name_start + namesize - 1].decode("utf-8", "replace")
        data_start = align(name_start + namesize, 4)
        data = buf[data_start : data_start + filesize]
        total = align(data_start + filesize, 4) - off
        yield name, mode, data, off, total
        off += total
        if name == "TRAILER!!!":
            break


def cpio_build(entries):
    """entries: list of (name, mode, data). Appends TRAILER."""
    out = io.BytesIO()
    ino = 1
    for name, mode, data in list(entries) + [("TRAILER!!!", 0, b"")]:
        nb = name.encode() + b"\x00"
        hdr = b"070701" + b"".join(
            ("%08X" % v).encode()
            for v in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0)
        )
        out.write(hdr)
        out.write(nb)
        out.write(b"\x00" * (align(len(hdr) + len(nb), 4) - len(hdr) - len(nb)))
        out.write(data)
        out.write(b"\x00" * (align(len(data), 4) - len(data)))
        ino += 1
    return out.getvalue()


# ---------------------------------------------------------------- payload

INIT_HOOK = b"""#!/system/bin/sh
# kernist ramdisk init hook - appended by kernist-patch
# Runs before zygote; starts the daemon and loads Zygisk if present.
KERNIST_DIR=/data/adb/kernist
if [ -x "$KERNIST_DIR/kernistd" ]; then
  "$KERNIST_DIR/kernistd" --daemon --early-boot >"$KERNIST_DIR/logs/early.log" 2>&1 &
fi
"""


def patch_image(img, out_path, backend, dry_run=False, layers=None):
    comp = img._ramdisk_comp()
    if comp in ("empty", "unknown"):
        raise SystemExit("ramdisk is %s - nothing to hook, refusing to patch" % comp)

    raw_rd = img.ramdisk()
    cpio = decompress(raw_rd, comp)
    # drop the TRAILER entry; cpio_build always re-appends it at the end
    entries = [(n, m, d) for n, m, d, _o, _t in cpio_iter(cpio) if n != "TRAILER!!!"]
    names = {n for n, _m, _d in entries}

    added = []
    new_entries = list(entries)
    # The image is patched for *every* layer the kernel supports, so the ramdisk
    # records the whole stack rather than one chosen backend (ADR-008).
    # Canonical form: sorted keys, no spaces. The Kotlin engine in the app writes
    # the same bytes for the same input, so a patched image can be byte-compared
    # between the two implementations (scripts/test.sh does exactly that).
    layer_json = json.dumps(
        layers or {}, sort_keys=True, separators=(",", ":")
    ).encode() + b"\n"
    for path, data, mode in (
        ("sbin/omnihook.sh", INIT_HOOK, 0o100755),
        ("kernist/backend", backend.encode() + b"\n", 0o100644),
        ("kernist/layers.json", layer_json, 0o100644),
    ):
        if path in names:
            new_entries = [(n, m, data if n == path else d) for n, m, d in new_entries]
        else:
            new_entries.append((path, mode, data))
            added.append(path)

    new_cpio = cpio_build(new_entries)
    new_rd = compress(new_cpio, comp)

    # repack preserving every other section byte-for-byte
    p = img.page_size
    hv = img.header_version
    out = bytearray(img.raw)

    kernel_len = img.kernel_size
    rd_off = img.ramdisk_offset
    rd_end = rd_off + align(img.ramdisk_size, p)

    new_rd_region = new_rd + b"\x00" * (align(len(new_rd), p) - len(new_rd))
    delta = len(new_rd_region) - (rd_end - rd_off)

    body = bytearray()
    body += img.raw[:rd_off]
    body += new_rd_region
    body += img.raw[rd_end:]
    out = body

    # update ramdisk_size at its version-correct offset
    if hv >= 3:
        struct.pack_into("<I", out, 12, len(new_rd))
    else:
        struct.pack_into("<I", out, 16, len(new_rd))

    # v0/v1/v2 carry a SHA-1 over kernel + ramdisk + second at offset 576 (the
    # `id` field). Changing the ramdisk invalidates it, and a bootloader that
    # verifies it will refuse the image. v3+ removed the field.
    if hv < 3:
        h = hashlib.sha1()
        h.update(bytes(out[img.kernel_offset : img.kernel_offset + img.kernel_size]))
        rd_off = img.ramdisk_offset
        h.update(bytes(out[rd_off : rd_off + len(new_rd)]))
        if getattr(img, "second_size", 0):
            s_off = rd_off + align(len(new_rd), p)
            h.update(bytes(out[s_off : s_off + img.second_size]))
        out[576:596] = h.digest()

    plan = {
        "out": out_path,
        "backend": backend,
        "added": added,
        "ramdisk_before": img.ramdisk_size,
        "ramdisk_after": len(new_rd),
        "bootconfig_size": img.bootconfig_size,
        "delta_bytes": delta,
    }
    if not dry_run:
        with open(out_path, "wb") as f:
            f.write(out)
    return plan


# ---------------------------------------------------------------- backend plan


def version_tuple(v):
    return (v >> 25 & 0x7F, v >> 18 & 0x7F, v >> 11 & 0x7F)


def decide_backend(img, kernel_release=None, has_kallsyms=None):
    """Decide which *layers* this boot image supports (ADR-008).

    The name is kept for callers, but it no longer returns "the one backend".
    It returns the merged stack: which of `grants` / `kernel` / `mount` this
    kernel can support, and who provides each. Magisk, KernelSU and APatch solve
    different problems, so a device takes every layer it is capable of.

    The mount layer is always available -- it is ours, and it is the reason no
    metamodule is needed (ADR-002). `grants` needs a KernelSU-capable GKI kernel;
    `kernel` needs KernelPatch's range and CONFIG_KALLSYMS.
    """
    reasons = []
    if kernel_release is None:
        reasons.append("kernel release unknown - assuming GKI-capable 5.10")
        kv = GKI_MIN
        guessed = True
    else:
        kv = tuple(int(x) for x in kernel_release.split("-")[0].split(".")[:2])
        guessed = False

    ramdisk = img._ramdisk_comp()
    if ramdisk in ("empty", "unknown"):
        reasons.append(
            "no usable ramdisk (%s) - the mount layer cannot be staged in a "
            "ramdisk, it will have to be daemon-only" % ramdisk
        )

    layers = {
        "mount": {
            "provider": "kernist",
            "enforced": ramdisk not in ("empty", "unknown"),
        }
    }

    if GKI_MIN <= kv <= KSU_MAX:
        reasons.append(
            "kernel %s is inside the KernelSU GKI range 5.10..6.18 -> grants layer"
            % ".".join(map(str, kv))
        )
        layers["grants"] = {"provider": "ksu", "enforced": True}
    elif kv > KSU_MAX:
        reasons.append(
            "kernel %s is newer than KernelSU's 6.18 support -> no grants layer"
            % ".".join(map(str, kv))
        )
    else:
        reasons.append(
            "kernel %s is below the KernelSU GKI floor 5.10 -> no grants layer"
            % ".".join(map(str, kv))
        )

    if KP_MIN <= kv <= KP_MAX:
        if has_kallsyms is False:
            reasons.append(
                "CONFIG_KALLSYMS=n -> KernelPatch unavailable, no kernel layer"
            )
        else:
            reasons.append(
                "non-GKI kernel %s inside KernelPatch's 3.18..6.12 -> kernel layer"
                % ".".join(map(str, kv))
            )
            layers["kernel"] = {"provider": "apatch", "enforced": True}
    elif kv < KP_MIN:
        reasons.append(
            "kernel %s below KernelPatch's 3.18 floor" % ".".join(map(str, kv))
        )

    active = [k for k in ("grants", "kernel", "mount") if k in layers]
    if len(active) == 3:
        mode = "merged"
    elif len(active) > 1:
        mode = "partial"
    elif active:
        mode = "single"
    else:
        mode = "none"

    # `backend` is what the old API returned and what callers still print. It is
    # now the mode, so a script that expected "app_profile" sees "merged" -- see
    # ADR-008; there is no single backend any more.
    return mode, reasons, layers


# ---------------------------------------------------------------- commands


def load(path):
    with open(path, "rb") as f:
        img = BootImage(f.read())
    img.name = path
    return img


def cmd_inspect(args):
    img = load(args.image)
    print(json.dumps(img.info(), indent=2))
    entries = (
        [
            n
            for n, _m, _d, _o, _t in cpio_iter(
                decompress(img.ramdisk(), img._ramdisk_comp())
            )
        ]
        if img._ramdisk_comp() not in ("empty", "unknown")
        else []
    )
    print("ramdisk entries: %d" % len(entries), file=sys.stderr)
    for marker, label in (
        ("init", "android init"),
        ("overlay.d", "omnipatch/overlay dir"),
        ("sbin/omnihook.sh", "kernist hook present"),
        ("data/adb/magisk", "magisk in ramdisk"),
        ("data/adb/ksu", "kernelsu dir"),
        ("data/adb/ap", "apatch dir"),
    ):
        if marker in entries:
            print("  + %s (%s)" % (marker, label), file=sys.stderr)
    return 0


def cmd_plan(args):
    img = load(args.image)
    mode, reasons, layers = decide_backend(img, args.kernel, args.kallsyms)
    print(
        json.dumps(
            {
                "image": args.image,
                "header_version": img.header_version,
                "ramdisk_compression": img._ramdisk_comp(),
                "kernel_release_assumed": args.kernel or "5.10 (assumed)",
                # `backend` is kept for compatibility and now carries the
                # composition mode; `layers` is the real answer (ADR-008).
                "backend": mode,
                "mode": mode,
                "layers": layers,
                "active": [k for k in ("grants", "kernel", "mount") if k in layers],
                "merged": mode == "merged",
                "why": reasons,
            },
            indent=2,
        )
    )
    return 0


def cmd_patch(args):
    img = load(args.image)
    mode, reasons, layers = decide_backend(img, args.kernel, args.kallsyms)
    # An explicit --layers wins: the parity test needs both engines to receive
    # byte-identical input, otherwise a difference in the recorded layers looks
    # like a difference in the patcher.
    if getattr(args, "layers", None):
        layers = json.loads(args.layers)
    if getattr(args, "backend", None):
        # The flag exists to label the image for testing. It used to be accepted
        # and silently ignored, which made `--backend userspace` a lie.
        mode = args.backend
    # Patching installs every layer the kernel supports, not a chosen one. The
    # `--backend` flag overrides the *labelling*, not which layers are written.
    plan = patch_image(img, args.out, mode, args.dry_run, layers=layers)
    plan.setdefault("mode", mode)
    plan.setdefault("layers", layers)
    print(json.dumps(plan, indent=2))
    if args.dry_run:
        print("dry run: nothing written")
    return 0


def cmd_verify(args):
    img = load(args.image)
    comp = img._ramdisk_comp()
    if comp in ("empty", "unknown"):
        print("FAIL: ramdisk %s" % comp)
        return 1
    names = {n for n, _m, _d, _o, _t in cpio_iter(decompress(img.ramdisk(), comp))}
    ok = True
    for req in ("sbin/omnihook.sh", "kernist/backend"):
        if req in names:
            print("ok:   %s present" % req)
        else:
            print("FAIL: %s missing" % req)
            ok = False
    if "init" not in names:
        print("warn: no 'init' in ramdisk (unusual)")
    print("verify: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="kernist-patch",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("image")
        p.add_argument(
            "--kernel", help="kernel release, e.g. 5.10.198 (from `uname -r`)"
        )
        p.add_argument(
            "--kallsyms",
            type=lambda v: v.lower() not in ("0", "no", "false"),
            help="CONFIG_KALLSYMS=y/n",
        )

    p = sub.add_parser("inspect", help="dump boot image structure")
    p.add_argument("image")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("plan", help="predict which backend the device gets")
    common(p)
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("patch", help="append the kernist hook to the ramdisk")
    common(p)
    p.add_argument("-o", "--out", required=True)
    p.add_argument(
        "--backend",
        choices=[APP_PROFILE, KERNELPATCH, USERSPACE],
        help="override the auto-detected backend",
    )
    p.add_argument("--dry-run", action="store_true")
    p.add_argument(
        "--layers",
        help="JSON object of layers to record, overriding auto-detection. Used by "
             "the parity test so both engines receive identical input.",
    )
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("verify", help="check a patched image")
    p.add_argument("image")
    p.set_defaults(func=cmd_verify)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
