package dev.kernist.manager.core

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

/**
 * Android boot image parsing and repacking, in Kotlin, with no external tools.
 *
 * This mirrors `patch/kernist-patch.py` exactly — same magic, same field
 * offsets, same cpio walk, same "preserve every other section byte-for-byte"
 * rule. The Python version is what the CLI and the host tests exercise; this one
 * is what the app uses, because a phone with no root and no python3 still has to
 * be able to say whether a boot image is patchable, and later patch it.
 *
 * Supported: header_version 0, 1, 2 (2048/4096/8192/16384 pages) and 3, 4
 * (4096 pages). `vendor_boot` is rejected on purpose: it has no ramdisk to hook.
 *
 * What this deliberately does NOT do: decompress or recompress. Reading the
 * ramdisk's compression is used to *refuse* an image we cannot safely repack,
 * rather than to produce one we cannot verify.
 */
object BootImage {

    private val MAGIC_V0 = "ANDROID!".toByteArray(Charsets.US_ASCII)
    private val VENDOR_MAGIC_V3 = "VNDRBOOT".toByteArray(Charsets.US_ASCII)
    private val CPIO_MAGIC = "070701".toByteArray(Charsets.US_ASCII)

    /** Where a boot image came from, and why it cannot be used if it can't. */
    data class Failure(val reason: String) : Exception(reason)

    /**
     * A parsed image. All offsets are absolute byte offsets into [raw].
     *
     * [ramdiskNormal] and [ramdiskTail] split the ramdisk region into the part
     * that is real data and the padding that follows it. Repacking must keep the
     * tail so a size change cannot shift anything we do not understand.
     */
    class Image(
        val raw: ByteArray,
        val headerVersion: Int,
        val headerSize: Int,
        val pageSize: Int,
        val kernelSize: Int,
        val ramdiskSize: Int,
        val secondSize: Int,
        val dtbSize: Int,
        val bootconfigSize: Int,
        val kernelOffset: Int,
        val ramdiskOffset: Int,
        val bootconfigOffset: Int,
    ) {
        val size: Int get() = raw.size

        fun kernel(): ByteArray =
            raw.copyOfRange(kernelOffset, minOf(kernelOffset + kernelSize, raw.size))

        fun ramdisk(): ByteArray =
            ramdiskOffset.let { o -> raw.copyOfRange(o, minOf(o + ramdiskSize, raw.size)) }

        /** Bytes of the ramdisk region beyond the declared ramdisk size (alignment pad). */
        val ramdiskPad: Int get() = align(ramdiskSize, pageSize) - ramdiskSize

        val kernelKind: String by lazy {
            val k = kernel()
            when {
                k.size >= 2 && k[0] == 0x1f.toByte() && k[1] == 0x8b.toByte() -> "gzip"
                k.size >= 4 && k[0] == 0xfd.toByte() && k[1] == 0x37.toByte() &&
                    k[2] == 0x7a.toByte() && k[3] == 0x58.toByte() -> "lzma/xz-ish"
                k.size >= 4 && k[0] == 0x5d.toByte() && k[1] == 0.toByte() ->
                    "lzma/xz-ish"
                contains(k, "ARM\u0000d".toByteArray().take(4).toByteArray(), 0x40) ||
                    contains(k, "ARMd".toByteArray(), 0x40) -> "arm64 image header"
                k.size >= 4 && k[0] == 0.toByte() && k[1] == 0.toByte() &&
                    k[2] == 0xa0.toByte() && k[3] == 0xe1.toByte() -> "arm32"
                k.size >= 2 && k[0] == 'M'.code.toByte() && k[1] == 'Z'.code.toByte() -> "x86"
                k.size >= 4 && k[0] == 0x7f.toByte() && k[1] == 'E'.code.toByte() &&
                    k[2] == 'L'.code.toByte() && k[3] == 'F'.code.toByte() -> "ELF"
                else -> "unknown"
            }
        }

        /** Compression of the ramdisk, which decides whether we can repack it. */
        val ramdiskKind: String by lazy {
            val r = ramdisk()
            when {
                r.isEmpty() -> "empty"
                r.size >= 2 && r[0] == 0x1f.toByte() && r[1] == 0x8b.toByte() -> "gzip"
                r.size >= 4 && r[0] == 0x28.toByte() && r[1] == 0xb5.toByte() &&
                    r[2] == 0x2f.toByte() && r[3] == 0xfd.toByte() -> "zstd"
                r.size >= 6 && startsWith(r, "\u00fd7zXZ\u0000".toByteArray(Charsets.ISO_8859_1)) ->
                    "xz"
                r.size >= 4 && r[0] == 0x02.toByte() && r[1] == 0x21.toByte() &&
                    r[2] == 0x4c.toByte() && r[3] == 0x18.toByte() -> "lz4-legacy"
                r.size >= 4 && r[0] == 0x04.toByte() && r[1] == 0x22.toByte() &&
                    r[2] == 0x4d.toByte() && r[3] == 0x18.toByte() -> "lz4"
                r.size >= 3 && r[0] == 0x5d.toByte() && r[1] == 0.toByte() &&
                    r[2] == 0.toByte() -> "lzma"
                startsWith(r, CPIO_MAGIC) -> "uncompressed-cpio"
                else -> "unknown"
            }
        }

        /**
         * Can this image be repacked after editing the ramdisk?
         *
         * gzip and raw cpio are both doable in pure Kotlin: `java.util.zip` ships
         * GZIPInputStream/GZIPOutputStream. lz4, zstd and xz are not in the JDK or
         * on Android, so those are refused with a reason rather than half-done.
         */
        val repackable: Boolean
            get() = ramdiskKind == "uncompressed-cpio" || ramdiskKind == "gzip"

        fun describe(): Map<String, Any> = linkedMapOf(
            "header_version" to headerVersion,
            "header_size" to headerSize,
            "page_size" to pageSize,
            "size" to size,
            "kernel_size" to kernelSize,
            "kernel" to kernelKind,
            "ramdisk_size" to ramdiskSize,
            "ramdisk" to ramdiskKind,
            "second_size" to secondSize,
            "dtb_size" to dtbSize,
            "bootconfig_size" to bootconfigSize,
            "repackable" to repackable,
        )
    }

    fun align(n: Int, page: Int): Int = (n + page - 1) / page * page

    /** Inflate a ramdisk we support. Never guesses: unknown compression throws. */
    fun decompress(data: ByteArray, kind: String): ByteArray = when (kind) {
        "gzip" -> java.util.zip.GZIPInputStream(data.inputStream()).use { it.readBytes() }
        "uncompressed-cpio" -> data
        else -> throw Failure(
            "ramdisk is $kind; kernist patches gzip or raw cpio in-app. " +
                "Re-pack with magiskboot for $kind.",
        )
    }

    // -------------------------------------------------------------- parsing

    private fun u32(raw: ByteArray, off: Int): Int =
        java.nio.ByteBuffer.wrap(raw, off, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).int

    private fun u64(raw: ByteArray, off: Int): Long =
        java.nio.ByteBuffer.wrap(raw, off, 8).order(java.nio.ByteOrder.LITTLE_ENDIAN).long

    private fun startsWith(hay: ByteArray, needle: ByteArray): Boolean {
        if (hay.size < needle.size) return false
        for (i in needle.indices) if (hay[i] != needle[i]) return false
        return true
    }

    private fun contains(hay: ByteArray, needle: ByteArray, within: Int): Boolean {
        if (needle.isEmpty()) return false
        val end = minOf(within, hay.size) - needle.size
        var i = 0
        while (i <= end) {
            var j = 0
            while (j < needle.size && hay[i + j] == needle[j]) j++
            if (j == needle.size) return true
            i++
        }
        return false
    }

    /** Parse [raw] as a boot image. Throws [Failure] with a user-readable reason. */
    fun parse(raw: ByteArray): Image {
        if (raw.size < 1700) {
            throw Failure("file is too small to be a boot image (${raw.size} bytes)")
        }
        if (startsWith(raw, VENDOR_MAGIC_V3)) {
            throw Failure("vendor_boot image — no ramdisk to hook, not supported")
        }
        if (!startsWith(raw, MAGIC_V0)) {
            throw Failure("no ANDROID! magic — this is not an Android boot image")
        }

        var hv = u32(raw, 40)
        var pageSize = if (hv in 3..4) 4096 else u32(raw, 36)
        if (hv !in 0..4) {
            // Some v3 images ship with header_version left at zero. Detect by the
            // 4096-byte page in the v3 field position plus a zero v0 field.
            if (u32(raw, 20) == 4096 && u32(raw, 36) == 0) {
                hv = 3
            } else {
                throw Failure("unrecognised header_version $hv")
            }
        }

        val kernelSize: Int
        val ramdiskSize: Int
        val secondSize: Int
        val dtbSize: Int
        val bootconfigSize: Int
        val headerSize: Int
        val kernelOffset: Int
        val ramdiskOffset: Int
        val bootconfigOffset: Int

        if (hv in 3..4) {
            pageSize = 4096
            kernelSize = u32(raw, 8)
            ramdiskSize = u32(raw, 12)
            headerSize = u32(raw, 20)
            secondSize = 0
            dtbSize = 0
            kernelOffset = pageSize
            ramdiskOffset = pageSize + align(kernelSize, pageSize)
            if (hv == 4) {
                bootconfigSize = u32(raw, 1584)
                bootconfigOffset = ramdiskOffset + align(ramdiskSize, pageSize)
            } else {
                bootconfigSize = 0
                bootconfigOffset = 0
            }
        } else {
            if (pageSize !in listOf(2048, 4096, 8192, 16384)) {
                throw Failure("implausible page size $pageSize")
            }
            kernelSize = u32(raw, 8)
            ramdiskSize = u32(raw, 16)
            secondSize = u32(raw, 24)
            headerSize = if (hv == 0) 1632 else u32(raw, 1644)
            dtbSize = if (hv >= 1) u64(raw, 1648).toInt() else 0
            bootconfigSize = 0
            bootconfigOffset = 0
            kernelOffset = pageSize
            ramdiskOffset = pageSize + align(kernelSize, pageSize)
        }

        return Image(
            raw = raw,
            headerVersion = hv,
            headerSize = headerSize,
            pageSize = pageSize,
            kernelSize = kernelSize,
            ramdiskSize = ramdiskSize,
            secondSize = secondSize,
            dtbSize = dtbSize,
            bootconfigSize = bootconfigSize,
            kernelOffset = kernelOffset,
            ramdiskOffset = ramdiskOffset,
            bootconfigOffset = bootconfigOffset,
        )
    }

    fun parse(file: File): Image = parse(file.readBytes())

    // ------------------------------------------------------------------ cpio

    /** One entry of an uncompressed newc cpio archive. */
    data class CpioEntry(val name: String, val mode: Int, val data: ByteArray, val offset: Int)

    /**
     * Walk a newc cpio archive.
     *
     * Same 13 hex fields at the same offsets as the Python walker, including the
     * 4-byte data alignment and the TRAILER stop. A malformed field is a real
     * failure, not a silent skip: a partially-read ramdisk would produce an image
     * that boots to nothing.
     */
    fun cpioEntries(buf: ByteArray): List<CpioEntry> {
        val out = mutableListOf<CpioEntry>()
        var off = 0
        while (off + 110 <= buf.size) {
            if (!startsWith(buf.copyOfRange(off, minOf(off + 6, buf.size)), CPIO_MAGIC)) break
            val fields = IntArray(13)
            for (i in 0 until 13) {
                val f = String(buf, off + 6 + i * 8, 8, Charsets.US_ASCII)
                fields[i] = try {
                    f.toLong(16).toInt()
                } catch (e: NumberFormatException) {
                    throw Failure("bad cpio field '$f' in entry at $off")
                }
            }
            val namesize = fields[11]
            val filesize = fields[6]
            val nameStart = off + 110
            if (nameStart + namesize > buf.size) break
            val name = String(buf, nameStart, namesize - 1, Charsets.UTF_8)
            val dataStart = align(nameStart + namesize, 4)
            val dataEnd = minOf(dataStart + filesize, buf.size)
            out += CpioEntry(name, fields[1], buf.copyOfRange(dataStart, dataEnd), off)
            if (name == "TRAILER!!!") break
            off = align(dataStart + filesize, 4)
        }
        return out
    }

    /** Rebuild a newc archive. Always appends TRAILER!!!, as the Python side does. */
    fun cpioBuild(entries: List<CpioEntry>): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var ino = 1
        val all = entries.filter { it.name != "TRAILER!!!" } +
            CpioEntry("TRAILER!!!", 0, ByteArray(0), 0)
        for (e in all) {
            val nb = e.name.toByteArray(Charsets.UTF_8) + 0
            val hdr = StringBuilder("070701")
            for (v in intArrayOf(ino, e.mode, 0, 0, 1, 0, e.data.size, 0, 0, 0, 0, nb.size, 0)) {
                hdr.append(String.format("%08X", v))
            }
            out.write(hdr.toString().toByteArray(Charsets.US_ASCII))
            out.write(nb)
            repeat(align(110 + nb.size, 4) - 110 - nb.size) { out.write(0) }
            out.write(e.data)
            repeat(align(e.data.size, 4) - e.data.size) { out.write(0) }
            ino++
        }
        return out.toByteArray()
    }

    // ----------------------------------------------------------------- patch

    /** What a patch would add or replace in the ramdisk. */
    data class Plan(
        val image: Image,
        val add: List<String>,
        val replace: List<String>,
        val refuse: String?,
        val layers: Map<String, Any>,
        val backend: String,
    ) {
        val ok: Boolean get() = refuse == null
    }

    /**
     * The ramdisk hook. Byte-identical in purpose to INIT_HOOK in
     * `patch/kernist-patch.py`: start the daemon before zygote runs.
     */
    private val INIT_HOOK: String = """
        #!/system/bin/sh
        # kernist ramdisk init hook - appended by kernist-patch
        # Runs before zygote; starts the daemon and loads Zygisk if present.
        KERNIST_DIR=/data/adb/kernist
        if [ -x "${'$'}KERNIST_DIR/kernistd" ]; then
          "${'$'}KERNIST_DIR/kernistd" --daemon --early-boot >"${'$'}KERNIST_DIR/logs/early.log" 2>&1 &
        fi
    """.trimIndent() + "\n"

    private val HOOK_PATHS = listOf("sbin/omnihook.sh", "kernist/backend", "kernist/layers.json")

    /** Work out what patching would do, without touching anything. */
    fun plan(image: Image, backend: String, layers: Map<String, Any>): Plan {
        if (!image.repackable) {
            return Plan(
                image, emptyList(), emptyList(),
                "ramdisk is ${image.ramdiskKind}; kernist patches gzip or raw cpio " +
                    "in-app. Re-pack with magiskboot for ${image.ramdiskKind}.",
                layers, backend,
            )
        }
        val names = cpioEntries(decompress(image.ramdisk(), image.ramdiskKind))
            .map { it.name }.toSet()
        return Plan(
            image,
            add = HOOK_PATHS.filter { it !in names },
            replace = HOOK_PATHS.filter { it in names },
            refuse = null,
            layers = layers,
            backend = backend,
        )
    }

    /**
     * Apply the patch, returning a complete new image.
     *
     * Every section other than the ramdisk is copied byte for byte and the
     * ramdisk's alignment pad is preserved, so the result differs from the input
     * only where it must.
     */
    fun patch(image: Image, backend: String, layers: Map<String, Any>): ByteArray {
        val p = plan(image, backend, layers)
        if (!p.ok) throw Failure(p.refuse!!)

        val comp = image.ramdiskKind
        val entries = cpioEntries(decompress(image.ramdisk(), comp))
            .filter { it.name != "TRAILER!!!" }

        val payload = mapOf(
            "sbin/omnihook.sh" to (INIT_HOOK.toByteArray() to 0x81ed),   // 0100755
            "kernist/backend" to ((backend + "\n").toByteArray() to 0x81a4), // 0100644
            "kernist/layers.json" to (layerJson(layers) to 0x81a4),
        )

        val present = entries.map { it.name }.toSet()
        val rebuilt = mutableListOf<CpioEntry>()
        for (e in entries) {
            val repl = payload[e.name]
            rebuilt += if (repl != null && e.name in HOOK_PATHS) {
                CpioEntry(e.name, repl.second, repl.first, e.offset)
            } else {
                e
            }
        }
        for (name in HOOK_PATHS) {
            if (name !in present) {
                val (data, mode) = payload[name]!!
                rebuilt += CpioEntry(name, mode, data, 0)
            }
        }

        val newRamdisk = compress(cpioBuild(rebuilt), comp)
        val page = image.pageSize
        val rdOff = image.ramdiskOffset
        val oldRegion = align(image.ramdiskSize, page)
        val newRegion = align(newRamdisk.size, page)
        val delta = newRegion - oldRegion

        val out = ByteArray(image.size + delta)
        // Everything up to the ramdisk, untouched (header + aligned kernel).
        System.arraycopy(image.raw, 0, out, 0, rdOff)
        // The new ramdisk.
        System.arraycopy(newRamdisk, 0, out, rdOff, newRamdisk.size)
        // Everything after the old ramdisk region, shifted to its new offset.
        val tailStart = rdOff + oldRegion
        if (tailStart < image.size) {
            System.arraycopy(image.raw, tailStart, out, rdOff + newRegion, image.size - tailStart)
        }

        writeRamdiskSize(out, image, newRamdisk.size)
        writeChecksum(out, image, newRamdisk.size)
        return out
    }

    /**
     * Serialise the layer record written into the ramdisk.
     *
     * Deliberately not `org.json.JSONObject`: this engine must run on a plain JVM
     * so the patcher can be tested against the Python one without an Android
     * runtime, and JSON here is two levels deep with string/bool values only.
     */
    private fun layerJson(layers: Map<String, Any>): ByteArray {
        fun scalar(v: Any?): String = when (v) {
            null -> "null"
            is Boolean -> v.toString()
            is Number -> v.toString()
            else -> "\"" + v.toString().replace("\\", "\\\\").replace("\"", "\\\"") + "\""
        }
        val parts = layers.entries.sortedBy { it.key }.map { (k, v) ->
            val inner = if (v is Map<*, *>) {
                v.entries.sortedBy { it.key.toString() }
                    .joinToString(",") { (ik, iv) -> "\"${ik}\":" + scalar(iv) }
            } else scalar(v)
            "\"$k\":{$inner}"
        }
        return ("{" + parts.joinToString(",") + "}\n").toByteArray()
    }

    /** Update ramdisk_size in whichever header layout this image uses. */
    private fun writeRamdiskSize(out: ByteArray, image: Image, newSize: Int) {
        val off = if (image.headerVersion in 3..4) 12 else 16
        java.nio.ByteBuffer.wrap(out, off, 4).order(java.nio.ByteOrder.LITTLE_ENDIAN).putInt(newSize)
    }

    /** Raw DEFLATE (no zlib/gzip wrapper) — what a gzip member carries. */
    private fun deflateRaw(data: ByteArray, level: Int): ByteArray {
        val d = java.util.zip.Deflater(level, true)
        try {
            d.setInput(data)
            d.finish()
            val out = java.io.ByteArrayOutputStream(data.size + 64)
            val buf = ByteArray(16384)
            while (!d.finished()) {
                val n = d.deflate(buf)
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        } finally {
            d.end()
        }
    }

    /**
     * A gzip member built by hand, so the output is reproducible.
     *
     * `GZIPOutputStream` stamps the current time into the header, so two runs on
     * identical input would produce different bytes and the patcher could never
     * be byte-tested. mtime=0, OS=unknown (0xff) and a level-9 deflate match
     * `compress()` in `patch/kernist-patch.py`.
     */
    private fun gzipWrap(data: ByteArray, deflated: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream(deflated.size + 18)
        // magic, CM=deflate, FLG=0, MTIME=0, XFL=2 (max compression), OS=unknown.
        // XFL must be 2, not 0: Python's gzip writes 2 at level 9, and one byte of
        // disagreement in the header made the two engines' output differ.
        out.write(byteArrayOf(0x1f, 0x8b.toByte(), 8, 0, 0, 0, 0, 0, 2, 0xff.toByte()))
        out.write(deflated)
        val crc = java.util.zip.CRC32().apply { update(data) }.value
        out.write(
            java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .putInt(crc.toInt())
                .putInt(data.size)
                .array(),
        )
        return out.toByteArray()
    }

    /**
     * Deflate a ramdisk back to the same compression it arrived in.
     *
     * The kernel expects the compression its bootloader declared, so patching a
     * gzip ramdisk with a raw cpio payload would produce an image that boots to a
     * black screen.
     */
    fun compress(data: ByteArray, kind: String): ByteArray = when (kind) {
        "gzip" -> gzipWrap(data, deflateRaw(data, 9))
        "uncompressed-cpio" -> data
        else -> throw Failure("cannot recompress a $kind ramdisk")
    }
    /** Recompute the v0/v1/v2 `id` field (offset 576) over kernel+ramdisk+second. */
    private fun writeChecksum(out: ByteArray, image: Image, ramdiskSize: Int) {
        if (image.headerVersion >= 3) return
        val md = java.security.MessageDigest.getInstance("SHA-1")
        md.update(out, image.kernelOffset, image.kernelSize)
        md.update(out, image.ramdiskOffset, ramdiskSize)
        if (image.secondSize > 0) {
            val secondOff = image.ramdiskOffset + align(ramdiskSize, image.pageSize)
            if (secondOff + image.secondSize <= out.size) {
                md.update(out, secondOff, image.secondSize)
            }
        }
        System.arraycopy(md.digest(), 0, out, 576, minOf(20, out.size - 576))
    }

    /**
     * Validate the v0..v2 checksum. Always true for v3+, which removed the field.
     *
     * This reads the on-disk `id` and compares it to a freshly computed digest, so
     * a truncated or shifted image is caught before anyone flashes it.
     */
    fun checksumOk(image: Image): Boolean {
        if (image.headerVersion >= 3) return true
        val md = java.security.MessageDigest.getInstance("SHA-1")
        md.update(image.raw, image.kernelOffset, image.kernelSize)
        md.update(image.raw, image.ramdiskOffset, image.ramdiskSize)
        if (image.secondSize > 0) {
            val secondOff = image.ramdiskOffset + align(image.ramdiskSize, image.pageSize)
            if (secondOff + image.secondSize <= image.raw.size) {
                md.update(image.raw, secondOff, image.secondSize)
            }
        }
        val want = md.digest()
        for (i in 0 until 20) {
            if (image.raw[576 + i] != want[i]) return false
        }
        return true
    }

    /** After patching, the hook entries present in the new ramdisk. */
    fun verify(patched: ByteArray): List<String> {
        val img = parse(patched)
        val names = cpioEntries(decompress(img.ramdisk(), img.ramdiskKind))
            .map { it.name }.toSet()
        return HOOK_PATHS.filter { it in names }
    }
}

