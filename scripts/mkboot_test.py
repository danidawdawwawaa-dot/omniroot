#!/usr/bin/env python3
"""mkboot_test.py - fabricate a valid Android boot image for testing the patcher.

Builds a header_version 0 or 3 boot image whose ramdisk is a real gzip'd cpio
containing a stub `init`, so omniroot-patch can be exercised end to end without
an Android device. Not a real device image: the kernel payload is a fake ARM64
header.
"""

import argparse
import gzip
import io
import struct
import sys

CPIO = b"070701"


def align(n, page):
    return (n + page - 1) // page * page


def cpio_build(entries):
    out = io.BytesIO()
    ino = 1
    for name, mode, data in list(entries) + [("TRAILER!!!", 0, b"")]:
        nb = name.encode() + b"\x00"
        hdr = CPIO + b"".join(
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


def fake_kernel(size=0x2000):
    # plausible arm64 Image header: 0x91005a4d ("ARMd" family magic at 0x38)
    k = bytearray(size)
    k[0x38:0x3C] = b"ARM\x64"
    struct.pack_into("<Q", k, 0x08, 0x80000)
    return bytes(k)


def build(header_version, page_size, out_path, kernel_release=None):
    entries = [
        ("init", 0o100755, b"#!/system/bin/sh\n# stub android init\n"),
        ("init.rc", 0o100644, b"on early-init\n    setprop ro.omniroot 1\n"),
        ("sbin/", 0o040755, b""),
    ]
    rd = gzip.compress(cpio_build(entries), mtime=0)
    kernel = fake_kernel()
    bootconfig = b"androidboot.hardware=omnitest\n" if header_version >= 4 else b""

    if header_version in (0, 1, 2):
        hdr_size = {0: 1632, 1: 1648, 2: 1660}[header_version]
        hdr = bytearray(hdr_size)
        hdr[0:8] = b"ANDROID!"
        struct.pack_into("<I", hdr, 8, len(kernel))
        struct.pack_into("<I", hdr, 16, len(rd))
        struct.pack_into("<I", hdr, 20, 0x0C000000)  # os_version android12
        struct.pack_into("<I", hdr, 36, page_size)
        struct.pack_into("<I", hdr, 40, header_version)
        struct.pack_into("<I", hdr, 164, hdr_size)
        hdr[48 : 48 + 16] = b"omnitest"
        hdr[64 : 64 + 32] = b"omniroot-test-cmdline"
        body = bytes(hdr)
        body += b"\x00" * (align(len(body), page_size) - len(body))
        body += kernel + b"\x00" * (align(len(kernel), page_size) - len(kernel))
        body += rd + b"\x00" * (align(len(rd), page_size) - len(rd))
        if header_version >= 1:
            body += b""  # dtb_size 0
    else:
        page_size = 4096
        hdr = bytearray(1584 + 64)
        hdr[0:8] = b"ANDROID!"
        struct.pack_into("<I", hdr, 8, len(kernel))
        struct.pack_into("<I", hdr, 12, len(rd))
        struct.pack_into("<I", hdr, 16, 0x0C000000)  # os_version
        struct.pack_into("<I", hdr, 20, 1584)  # header_size
        struct.pack_into("<I", hdr, 40, header_version)
        if header_version == 4:
            struct.pack_into("<I", hdr, 1584, len(bootconfig))  # bootconfig_size
        hdr[48 : 48 + 16] = b"omnitest"
        body = bytes(hdr)
        body = body[:1584] + b"\x00" * (4096 - 1584)
        body += kernel + b"\x00" * (align(len(kernel), 4096) - len(kernel))
        body += rd + b"\x00" * (align(len(rd), 4096) - len(rd))
        if bootconfig:
            body += bootconfig + b"\x00" * (
                align(len(bootconfig), 4096) - len(bootconfig)
            )

    with open(out_path, "wb") as f:
        f.write(body)
    return len(body)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", default="boot-test.img")
    ap.add_argument(
        "-v", "--header-version", type=int, default=3, choices=[0, 1, 2, 3, 4]
    )
    ap.add_argument("-p", "--page-size", type=int, default=2048)
    a = ap.parse_args()
    n = build(a.header_version, a.page_size, a.out)
    print("%s: header v%d, %d bytes" % (a.out, a.header_version, n))


if __name__ == "__main__":
    main()
