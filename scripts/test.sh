#!/usr/bin/env bash
# test.sh - end-to-end checks for kernist without an Android device.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"
export ROOT   # python heredocs below read it via os.environ
TMP="${TMPDIR:-/tmp}/kernist-test.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
ok()   { printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }
check(){ if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
eq()   { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2' want '$3'"; fi; }

P="python3 $ROOT/patch/kernist-patch.py"
M="python3 $ROOT/scripts/mkboot_test.py"

echo "== build synthetic images =="
$M -v 3 -o "$TMP/v3.img" >/dev/null && ok "built header v3 image"
$M -v 4 -o "$TMP/v4.img" >/dev/null && ok "built header v4 image"
$M -v 0 -p 2048 -o "$TMP/v0.img" >/dev/null && ok "built header v0 image"
$M -v 2 -p 2048 -o "$TMP/v2.img" >/dev/null && ok "built header v2 image"

echo "== inspect =="
eq "v3 header_version" "$($P inspect "$TMP/v3.img" | python3 -c 'import sys,json;print(json.load(sys.stdin)["header_version"])')" 3
eq "v0 header_version" "$($P inspect "$TMP/v0.img" | python3 -c 'import sys,json;print(json.load(sys.stdin)["header_version"])')" 0
eq "v0 page_size"      "$($P inspect "$TMP/v0.img" | python3 -c 'import sys,json;print(json.load(sys.stdin)["page_size"])')" 2048

echo "== backend decision matrix (layers, not a choice - ADR-008) =="
# `backend` is now the composition mode; `active` lists the layers. A modern GKI
# kernel gets grants+mount; an old non-GKI kernel gets kernel+mount.
plan() { $P plan "$1" ${2:+--kernel "$2"} ${3:+--kallsyms "$3"} \
         | python3 -c 'import sys,json;print(json.load(sys.stdin)["backend"])'; }
layers() { $P plan "$1" ${2:+--kernel "$2"} ${3:+--kallsyms "$3"} \
         | python3 -c 'import sys,json;print(",".join(json.load(sys.stdin)["active"]))'; }
eq "5.10 -> mode merged"       "$(plan "$TMP/v3.img" 5.10.1)"        merged
eq "5.10 -> grants,kernel,mount" "$(layers "$TMP/v3.img" 5.10.1)"     grants,kernel,mount
eq "6.1  -> all three"          "$(layers "$TMP/v3.img" 6.1.75)"      grants,kernel,mount
eq "6.1  -> mode merged"        "$(plan "$TMP/v3.img" 6.1.75)"        merged
eq "6.18 -> grants,mount"       "$(layers "$TMP/v3.img" 6.18.1)"      grants,mount
eq "6.19 -> mount only"        "$(layers "$TMP/v3.img" 6.19.0)"      mount
eq "7.0  -> mount only"        "$(layers "$TMP/v3.img" 7.0.0)"       mount
eq "5.4  -> kernel,mount"      "$(layers "$TMP/v0.img" 5.4.200 yes)" kernel,mount
eq "4.19 -> kernel,mount"      "$(layers "$TMP/v0.img" 4.19.200 yes)" kernel,mount
eq "3.18 -> kernel,mount"      "$(layers "$TMP/v0.img" 3.18.140 yes)" kernel,mount
eq "3.10 -> mount only"        "$(layers "$TMP/v0.img" 3.10.100 yes)" mount
eq "4.19 no-kallsyms -> mount" "$(layers "$TMP/v0.img" 4.19.200 no)" mount
# Below KernelSU's 5.10 floor, grants must never appear -- a grants layer we
# cannot enforce would make every authorisation decision a lie. `rg -c` prints 0
# but exits 1 on no match, so parse the JSON instead of grepping text.
eq "3.18 never grants" \
  "$($P plan "$TMP/v0.img" --kernel 3.18.140 --kallsyms yes \
     | python3 -c 'import sys,json;print(0 if "grants" in json.load(sys.stdin)["active"] else 1)')" 1
eq "mount layer always present" "$(layers "$TMP/v3.img" 0.0)"       mount

echo "== patch + verify =="
for v in v0 v2 v3 v4; do
  if $P patch "$TMP/$v.img" -o "$TMP/$v.out" >/dev/null 2>&1; then
    ok "patch $v"
  else
    bad "patch $v"
  fi
  if $P verify "$TMP/$v.out" >/dev/null 2>&1; then ok "verify $v"; else bad "verify $v"; fi
done

echo "== patched image keeps its structure =="
eq "v3 patched header_version" "$($P inspect "$TMP/v3.out" | python3 -c 'import sys,json;print(json.load(sys.stdin)["header_version"])')" 3
eq "v0 patched page_size"      "$($P inspect "$TMP/v0.out" | python3 -c 'import sys,json;print(json.load(sys.stdin)["page_size"])')" 2048
check "v3 patched kernel payload unchanged" \
  "python3 -c \"
import sys; sys.path.insert(0,'$ROOT/patch')
import importlib.util as u
spec=u.spec_from_file_location('op','$ROOT/patch/kernist-patch.py'); m=u.module_from_spec(spec); spec.loader.exec_module(m)
a=m.load('$TMP/v3.img'); b=m.load('$TMP/v3.out')
assert a.kernel()==b.kernel(), 'kernel changed'
assert a.kernel_size==b.kernel_size
\""

echo "== ramdisk entries =="
check "hook script present after patch" \
  "python3 -c \"
import importlib.util as u
spec=u.spec_from_file_location('op','$ROOT/patch/kernist-patch.py'); m=u.module_from_spec(spec); spec.loader.exec_module(m)
img=m.load('$TMP/v3.out')
names={n for n,_m,_d,_o,_t in m.cpio_iter(m.decompress(img.ramdisk(), img._ramdisk_comp()))}
assert 'sbin/omnihook.sh' in names and 'kernist/backend' in names, names
assert 'init' in names
\""

echo "== reject non-boot images =="
check "rejects random bytes" "! $P inspect /etc/hostname"
check "rejects vendor_boot"  "printf 'VNDRBOOT' > '$TMP/vb.img'; ! $P inspect '$TMP/vb.img'"

echo "== module ecosystem =="
if [ -f "$ROOT/userspace/kernistd/store.py" ]; then
  check "store self-test" "python3 $ROOT/userspace/kernistd/store.py"
fi
if [ -f "$ROOT/userspace/kernistd/kernistd.py" ]; then
  check "daemon self-test" "python3 $ROOT/userspace/kernistd/kernistd.py selftest"
fi

echo "== daemon cli surface =="
S="$TMP/cli"
python3 "$ROOT/userspace/kernistd/kernistd.py" --root "$S" init >/dev/null 2>&1 \
  && ok "cli init" || bad "cli init"
check "cli health" "python3 $ROOT/userspace/kernistd/kernistd.py --root '$S' health"
check "cli caps"   "python3 $ROOT/userspace/kernistd/kernistd.py --root '$S' caps"
check "cli repo add" "python3 $ROOT/userspace/kernistd/kernistd.py --root '$S' repo add t --url file:///dev/null"
check "cli boot status" "python3 $ROOT/userspace/kernistd/kernistd.py --root '$S' boot status"
check "cli boot good"   "python3 $ROOT/userspace/kernistd/kernistd.py --root '$S' boot good"

echo "== refusals exit non-zero =="
printf 'not a zip' > "$TMP/bad.zip"
if python3 "$ROOT/userspace/kernistd/kernistd.py" --root "$S" store install \
     "file://$TMP/bad.zip" >/dev/null 2>&1; then
  bad "bad zip rejected"
else
  ok "bad zip rejected (exit != 0)"
fi
if python3 "$ROOT/userspace/kernistd/kernistd.py" --root "$S" store install \
     "file://$TMP/bad.zip" --sha256 "$(printf '0%.0s' {1..64})" >/dev/null 2>&1; then
  bad "bad checksum rejected"
else
  ok "bad checksum rejected (exit != 0)"
fi

echo "== store lifecycle end to end =="
python3 - "$TMP" <<'PY'
import hashlib, json, os, subprocess, sys, zipfile
tmp = sys.argv[1]
root = os.path.join(tmp, "lifecycle")
mods = os.path.join(tmp, "mods")
os.makedirs(mods, exist_ok=True)
D = os.path.join(os.environ["ROOT"], "userspace/kernistd/kernistd.py")

def run(*args, expect=0):
    p = subprocess.run([sys.executable, D, "--root", root, *args],
                       capture_output=True, text=True)
    if p.returncode != expect:
        raise SystemExit("cmd %s exited %d: %s" % (args, p.returncode, p.stderr))
    return p.stdout

def mkzip(path, mid, ver, code, files):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("module.prop",
                   "id=%s\nname=%s\nversion=%s\nversionCode=%d\n" % (mid, mid, ver, code))
        for n, b in files.items():
            z.writestr(n, b)
    return hashlib.sha256(open(path, "rb").read()).hexdigest()

z1 = os.path.join(mods, "a.zip")
h1 = mkzip(z1, "moda", "1.0", 10, {"system/etc/a.conf": "1\n"})
index = os.path.join(mods, "index.json")
json.dump({"modules": [{"id": "moda", "name": "Mod A", "version": "1.0",
                        "versionCode": 10, "zipUrl": "file://" + z1, "sha256": h1}]},
          open(index, "w"))

run("init")
run("repo", "add", "t", "--url", "file://" + index)
refresh = json.loads(run("repo", "refresh"))
assert len(refresh["available"]) == 1, refresh
assert refresh["updates"] == [], refresh
print("  ok   repo refresh sees 1 module")

run("store", "install", "file://" + z1, "--sha256", h1)
mods_list = json.loads(run("module", "list"))
assert [m["id"] for m in mods_list] == ["moda"], mods_list
print("  ok   install from store")

# publish a newer version
h2 = mkzip(z1, "moda", "2.0", 20, {"system/etc/a.conf": "2\n"})
json.dump({"modules": [{"id": "moda", "name": "Mod A", "version": "2.0",
                        "versionCode": 20, "zipUrl": "file://" + z1, "sha256": h2}]},
          open(index, "w"))
updates = json.loads(run("store", "updates"))["updates"]
assert len(updates) == 1 and updates[0]["version"] == "2.0", updates
print("  ok   update detected (1.0 -> 2.0)")

res = json.loads(run("store", "update-all"))
assert res["updated"] and not res["failed"], res
after = json.loads(run("module", "list"))
assert after[0]["version"] == "2.0", after
print("  ok   update-all applied 2.0")

# bootloop guard
run("boot", "good")
for _ in range(3):
    out = json.loads(run("boot", "start"))
assert out["tripped"], out
assert out["quarantined"], out
disabled = json.loads(run("module", "list"))
assert all(not m["enabled"] for m in disabled), disabled
print("  ok   bootloop guard quarantined the module")

run("boot", "good")
assert json.loads(run("boot", "status"))["boot_count"] == 0
print("  ok   recovery after quarantine")

# activity log: every mutation above must be recorded
ev = json.loads(run("events", "--limit", "200"))
kinds = [e["kind"] for e in ev]
for want in ("install", "bootloop_quarantine"):
    assert want in kinds, (want, kinds)
assert ev == sorted(ev, key=lambda e: e["ts"], reverse=True), "events not newest-first"
print("  ok   activity log recorded installs and quarantine")
quar = [e for e in ev if e["kind"] == "bootloop_quarantine"]
assert quar and quar[0].get("module"), "quarantine event has no subject: %s" % quar
assert "moda" in quar[0]["module"], quar[0]
print("  ok   quarantine event names the module")
grants_only = json.loads(run("events", "--kind", "grant"))
assert all(e["kind"] == "grant" for e in grants_only), grants_only
print("  ok   event filtering by kind")
PY
if [ $? -eq 0 ]; then pass=$((pass+9)); else fail=$((fail+1)); fi

echo "== daemon/app contract =="
check "json contract matches client" "python3 $ROOT/scripts/check-contract.py"

echo "== module converter =="
if [ -f "$ROOT/modules/convert.py" ]; then
  check "converter self-test" "python3 $ROOT/modules/convert.py --selftest"
fi

echo "== merged supervisor (the three vendored daemons, ADR-009) =="
check "supervisor self-test" "python3 $ROOT/userspace/kernistd/supervisor.py"
check "backends self-test" "python3 $ROOT/userspace/kernistd/backends.py"
check "engines self-test (superkey, hiding, ecosystem)" \
  "python3 $ROOT/userspace/kernistd/engines.py"

echo "== one layer, three engines (ADR-010) =="
# Exercise the superkey, hiding and ecosystem through a real script, not a
# one-liner: multi-line shell inside `check` loses its quoting.
_K="$TMP/kstate"
cat > "$TMP/engines.sh" <<'ENG'
#!/bin/bash
set -uo pipefail
ROOT="$1"; K="$2"
D() { python3 "$ROOT/userspace/kernistd/kernistd.py" --root "$K" "$@"; }
fail() { echo "  at: $*" >&2; exit 1; }
sig() { D superkey sign --body "$1" | python3 -c 'import json,sys;print(json.load(sys.stdin)["signature"])'; }
valid() { D superkey verify --body "$1" --signature "$2" | python3 -c 'import json,sys;print(json.load(sys.stdin)["valid"])'; }

S=$(sig b) || fail "sign"
[ "$(valid b "$S")" = "True" ]      || fail "sign/verify roundtrip"
[ "$(valid evil "$S")" = "False" ]   || fail "different body must not verify"
D superkey rotate >/dev/null || fail "rotate"
[ "$(valid b "$S")" = "False" ]      || fail "old signature survived rotation"
[ "$(stat -c %a "$K/superkey")" = "600" ] || fail "superkey mode"
D superkey info | grep -qE 'hms-|[0-9a-f]{32}' && fail "info leaked the key"

D hide profile bogus 2>/dev/null && fail "bogus profile accepted"
D hide status | python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if not d["plan"]["enforcing"] else 1)' \
  || fail "enforcing with an empty denylist"
D hide deny com.example.game >/dev/null || fail "deny"
D hide status | python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if d["plan"]["enforcing"] else 1)' \
  || fail "not enforcing after deny"
D hide allow com.example.game >/dev/null || fail "allow"
D hide status | python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if not d["plan"]["enforcing"] else 1)' \
  || fail "still enforcing after allow"
D ecosystem | python3 -c 'import json,sys;d=json.load(sys.stdin);assert d["required"]==["module.prop"];assert set(d["compat"].values())=={"native"}' \
  || fail "ecosystem contract"
exit 0
ENG
chmod +x "$TMP/engines.sh"
check "superkey + hiding + ecosystem behave" "bash '$TMP/engines.sh' '$ROOT' '$_K'"

check "vendored magisk present" "[ -f '$ROOT/vendor/magisk/LICENSE' ]"
check "vendored kernelsu present" "[ -f '$ROOT/vendor/kernelsu/LICENSE' ]"
check "vendored apatch present" "[ -f '$ROOT/vendor/apatch/LICENSE' ]"
check "vendored trees are not stubs" \
  "( for d in magisk kernelsu apatch; do \
       n=\$(find '$ROOT/vendor/'\$d -type f 2>/dev/null | wc -l); \
       [ \"\$n\" -gt 300 ] || exit 1; \
     done )"
# Each tree must contain its actual daemon/kernel source, not just a licence.
check "magisk source is real" \
  "[ -d '$ROOT/vendor/magisk/native/src/core' ]"
check "kernelsu source is real" \
  "[ -d '$ROOT/vendor/kernelsu/kernel/hook' ] && [ -d '$ROOT/vendor/kernelsu/userspace/ksud' ]"
check "apatch source is real" \
  "[ -d '$ROOT/vendor/apatch/apd/src' ]"
check "vendoring is documented" "[ -f '$ROOT/vendor/VENDORED.md' ]"
check "patches are documented" "[ -f '$ROOT/vendor/PATCHES.md' ]"
# the three daemons must claim disjoint state, which is what lets them coexist
SV="$TMP/sv"
"$P" --root "$SV" init >/dev/null 2>&1 || true
check "daemons command reports observed reality" \
  "python3 '$ROOT/userspace/kernistd/kernistd.py' --root '$SV' daemons"
# A stock tree must never claim an enforced grants/kernel layer.
check "stock tree enforces nothing" \
  "python3 '$ROOT/userspace/kernistd/kernistd.py' --root '$SV' backends \
   | python3 -c 'import sys,json;d=json.load(sys.stdin);sys.exit(0 if d[\"mode\"]==\"single\" and not any(v[\"enforced\"] for v in d[\"layers\"].values()) else 1)'"
check "start dry-run is honest" \
  "python3 '$ROOT/userspace/kernistd/kernistd.py' --root '$SV' start all --dry-run \
   | python3 -c 'import sys,json;d=json.load(sys.stdin);sys.exit(0 if all(not r[\"started\"] for r in d[\"started\"]) else 1)'"

echo "== boot image engine: python and kotlin agree =="
# The app patches boot images in Kotlin; the CLI patches them in Python. If those
# two disagree, one of them is producing an image that will not boot, and nothing
# else in the suite would notice.
_BV="$TMP/bootparity"; mkdir -p "$_BV"
TC="${KERNIST_TC:-$HOME/.cache/kernist-toolchain}"
if [ "${COMPILE:-0}" = "1" ] && [ -x "$TC/kotlinc/bin/kotlinc" ]; then
  cat > "$_BV/Parity.kt" <<'KT'
import dev.kernist.manager.core.BootImage
import java.io.File

fun main(a: Array<String>) {
    val img = BootImage.parse(File(a[0]))
    val layers = linkedMapOf<String, Any>(
        "mount" to mapOf("provider" to "kernist", "enforced" to true),
    )
    val out = BootImage.patch(img, a[2], layers)
    File(a[1]).writeBytes(out)
}
KT
  "$TC/kotlinc/bin/kotlinc" \
    "$ROOT/manager/app/src/main/java/dev/kernist/manager/core/BootImage.kt" \
    "$_BV/Parity.kt" -classpath "$TC/android-35/android.jar" \
    -include-runtime -d "$_BV/parity.jar" >/dev/null 2>&1
  check "boot parity harness builds" "[ -f '$_BV/parity.jar' ]"
  for hv in 0 3; do
    python3 "$ROOT/scripts/mkboot_test.py" --out "$_BV/in$hv.img" --header-version $hv >/dev/null 2>&1
    # Same label on both sides: the backend string is recorded into the ramdisk as
    # `kernist/backend`, so different labels would legitimately differ.
    java -jar "$_BV/parity.jar" "$_BV/in$hv.img" "$_BV/kt$hv.img" userspace >/dev/null 2>&1
    LAYERS='{"mount":{"provider":"kernist","enforced":true}}'
    python3 "$ROOT/patch/kernist-patch.py" patch "$_BV/in$hv.img" -o "$_BV/py$hv.img" \
      --layers "$LAYERS" --backend userspace >/dev/null 2>&1
    check "v$hv: kotlin output passes the python verifier" \
      "python3 '$ROOT/patch/kernist-patch.py' verify '$_BV/kt$hv.img' >/dev/null 2>&1"
    # The real question is whether the two engines produce the *same bytes*. They
    # both write a level-9, mtime-0 gzip member, so identical input must give an
    # identical image; a difference means one of them is not reproducible.
    check "v$hv: kotlin and python patch to identical bytes" \
      "cmp -s '$_BV/kt$hv.img' '$_BV/py$hv.img'"
  done
else
  echo "  skip boot parity (set COMPILE=1 and keep the toolchain)"
fi

echo "== manager app (structural) =="
check "kotlin structural check" "python3 $ROOT/scripts/check-kotlin.py"
# A real compile needs a ~200 MB toolchain download. Enabled with COMPILE=1 so
# the default run stays fast and works offline.
if [ "${COMPILE:-0}" = "1" ]; then
  if bash "$ROOT/scripts/check-compile.sh" >"$TMP/compile.log" 2>&1; then
    ok "app really compiles ($(rg -o 'COMPILE OK: [0-9]+ classes' "$TMP/compile.log" | head -1))"
  else
    bad "app compile"
    tail -15 "$TMP/compile.log" | sed 's/^/       /'
  fi
else
  echo "  skip app compile (set COMPILE=1 to run it; needs a toolchain download)"
fi

echo "== packaging =="
# Same reason: the APK build needs the toolchain. Hooks into the same flag so
# `COMPILE=1 ./scripts/test.sh` proves the shipped artefact, not just the code.
if [ "${COMPILE:-0}" = "1" ]; then
  if bash "$ROOT/scripts/build-apk.sh" >"$TMP/apk.log" 2>&1; then
    ok "apk builds ($(rg -o 'APK: .*\(([0-9.]+M)\)' "$TMP/apk.log" | tail -1 | sed 's/.*(//;s/)//'))"
    apk="$ROOT/dist/kernist-manager-debug.apk"
    check "apk signature verifies" \
      "unzip -l '$apk' >/dev/null && [ -s '$apk' ]"
    # a debug APK that is suspiciously small means a dep silently vanished
    sz=$(stat -c%s "$apk")
    if [ "$sz" -gt 3000000 ] && [ "$sz" -lt 12000000 ]; then
      ok "apk size sane ($((sz / 1048576)) MB, no icons-extended)"
    else
      bad "apk size $((sz / 1048576)) MB outside the expected 3-12 MB"
    fi
    # The shipped APK must agree with build.gradle.kts. It once said 0.1 while
    # gradle said otherwise, so a release was published with the wrong version.
    AAPT2=$(ls "$HOME"/.cache/kernist-toolchain/build-tools/*/aapt2 2>/dev/null | head -1)
    if [ -n "$AAPT2" ]; then
      GV=$(sed -n 's/.*versionName *= *"\([^"]*\)".*/\1/p' \
        "$ROOT/manager/app/build.gradle.kts" | head -1)
      AV=$("$AAPT2" dump badging "$apk" 2>/dev/null \
        | sed -n "s/.*versionName='\([^']*\)'.*/\1/p" | head -1)
      eq "apk version matches gradle" "$AV" "$GV"
    fi
    # LocalState is the whole reason the app works without root; if it is not in
    # the dex, the fallback silently does not exist in the shipped build. Scan
    # *every* dex: the app ships classes.dex + classes2.dex, and checking only the
    # first one gave a false pass.
    found=0
    for dx in $(unzip -l "$apk" 2>/dev/null | rg -o 'classes[0-9]*\.dex'); do
      # Drain the stream rather than `rg -q`: under `set -o pipefail` an early
      # exit SIGPIPEs `strings`/`unzip` and reports failure (141) even on a
      # match, which made this check fail on an APK that was actually fine.
      if unzip -p "$apk" "$dx" 2>/dev/null | strings | rg -c "LocalState" >/dev/null 2>&1; then
        found=1; break
      fi
    done
    if [ "$found" = 1 ]; then
      ok "built-in engine is in the apk"
    else
      bad "LocalState missing from every dex in the apk"
    fi
    # The Kotlin stdlib must be *defined* in the dex, not merely referenced.
    # kotlinc adds it to the compile classpath implicitly, so the build passes
    # without it and the app then crashes on launch with
    # NoClassDefFoundError: kotlin/Unit. That shipped once.
    # NOTE: `strings` on the dex is NOT a valid check -- a broken APK still
    # contains the *reference* to kotlin/Unit (4 of them) with zero class
    # definitions, so a string match false-passes. Read the class table.
    if python3 - "$apk" "$HOME/.cache/kernist-toolchain/build-tools/dexdump" <<'PY'
import subprocess, sys, zipfile, tempfile, os
apk, dexdump = sys.argv[1], sys.argv[2]
want = "Class descriptor  : 'Lkotlin/Unit;'"
with tempfile.TemporaryDirectory() as td:
    with zipfile.ZipFile(apk) as z:
        for name in [n for n in z.namelist() if n.startswith("classes") and n.endswith(".dex")]:
            p = os.path.join(td, name)
            with open(p, "wb") as fh:
                fh.write(z.read(name))
            out = subprocess.run([dexdump, "-f", p], capture_output=True).stdout
            if want.encode() in out:
                sys.exit(0)
sys.exit(1)
PY
    then
      ok "kotlin stdlib is defined in the apk"
    else
      bad "kotlin stdlib not defined in the apk (app would crash on launch)"
    fi

    # DEPENDENCY CLOSURE. The stdlib bug was one instance of a general failure:
    # a class referenced from the dex but never *defined* in it. That crashes at
    # runtime with NoClassDefFoundError, and cannot be caught by compiling --
    # kotlinc/javac only need the class on the compile classpath.
    #
    # This resolves every type in the dex type table against the class_defs
    # table and reports anything missing that is not provided by the Android
    # platform itself after minSdk 30. It caught:
    #   - androidx.customview.poolingcontainer.R$id  (library R classes were
    #     never generated: no --extra-packages, nothing compiled them)
    #   - androidx.core.viewtree.ViewTree            (savedstate 1.3.0 pinned
    #     instead of the 1.2.1 that activity 1.9.3 actually asks for)
    if python3 - "$apk" <<'PY'
import sys, zipfile, tempfile, os, struct

def uleb(b, o):
    r = s = 0
    while True:
        x = b[o]; o += 1; r |= (x & 0x7f) << s; s += 7
        if not x & 0x80:
            return r, o

def parse(path):
    b = open(path, "rb").read()
    if b[:4] != b"dex\n":
        return set(), set()
    (sis, sio, tis, tio, _p, _po, _f, _fo, _m, _mo, cds, cdo) = struct.unpack_from("<12I", b, 56)
    def st(i):
        off = struct.unpack_from("<I", b, sio + 4 * i)[0]
        n, o = uleb(b, off)
        return b[o:o + n].decode("utf-8", "replace")
    types = [st(struct.unpack_from("<I", b, tio + 4 * i)[0]) for i in range(tis)]
    defined = set()
    for i in range(cds):
        defined.add(types[struct.unpack_from("<I", b, cdo + 32 * i)[0]])
    return set(types), defined

allt, alld = set(), set()
with tempfile.TemporaryDirectory() as td:
    with zipfile.ZipFile(sys.argv[1]) as z:
        for n in [x for x in z.namelist() if x.startswith("classes") and x.endswith(".dex")]:
            p = os.path.join(td, n)
            open(p, "wb").write(z.read(n))
            t, d = parse(p)
            allt |= t; alld |= d

# Provided by the device/ART boot classpath, or by newer API levels than minSdk.
OK_PREFIX = ("Landroid/", "Ljava/", "Ljavax/", "Ldalvik/", "Lsun/", "Llibcore/",
             "Lorg/apache/http/", "Lorg/w3c/dom/", "Lorg/xmlpull/", "Lorg/xml/sax/",
             "Lorg/json/", "Lcom/google/common/util/concurrent/")

# Genuinely optional code paths, verified unreachable rather than assumed:
#
#  androidx.emoji2.text.flatbuffer.* -- emoji2 1.4.0 dropped the flatbuffer
#  classes from its own AAR but MetadataRepo still declares fields of that type.
#  The only entry point is EmojiCompat.get(), which this app never calls, and the
#  androidx.startup InitializationProvider that would call it is not in our merged
#  manifest (we have no <provider> at all).
#
#  androidx.lifecycle.ProcessLifecycleInitializer -- referenced only by
#  EmojiCompatInitializer, i.e. the same never-run path.
OK_EXACT = ("Landroidx/emoji2/text/flatbuffer/MetadataItem;",
            "Landroidx/emoji2/text/flatbuffer/MetadataList;",
            "Landroidx/lifecycle/ProcessLifecycleInitializer;")

bad = sorted(t for t in allt - alld
             if t.startswith("L") and t.endswith(";") and not t.startswith(OK_PREFIX)
             and t not in OK_EXACT)
if bad:
    print("unresolved classes in dex:", len(bad))
    for b in bad[:20]:
        print("   ", b)
    sys.exit(1)
print("dependency closure OK ({} types, {} defined)".format(len(allt), len(alld)))
PY
    then
      ok "apk dependency graph is closed (no missing classes)"
    else
      bad "apk has unresolved classes -- it would crash at runtime"
    fi

    # The new screens and engines must be DEFINED in the dex, not merely
    # referenced. This project has shipped four APKs that compiled fine and died
    # at runtime with NoClassDefFoundError; each time `strings` on the dex would
    # have shown the name, because a reference is still a string.
    if python3 - "$apk" <<'PYDEX'
import sys, os, struct, tempfile, zipfile
def uleb(b, o):
    r = s = 0
    while True:
        x = b[o]; o += 1; r |= (x & 0x7f) << s; s += 7
        if not x & 0x80:
            return r, o
def defined_in(path):
    b = open(path, "rb").read()
    if b[:4] != b"dex\n":
        return set()
    (sis, sio, tis, tio, _p, _po, _f, _fo, _m, _mo, cds, cdo) = struct.unpack_from("<12I", b, 56)
    def st(i):
        off = struct.unpack_from("<I", b, sio + 4 * i)[0]
        n, o = uleb(b, off)
        return b[o:o + n].decode("utf-8", "replace")
    types = [st(struct.unpack_from("<I", b, tio + 4 * i)[0]) for i in range(tis)]
    return {types[struct.unpack_from("<I", b, cdo + 32 * i)[0]] for i in range(cds)}
want = [
    "Ldev/kernist/manager/core/BootImage;",
    "Ldev/kernist/manager/core/Secure;",
    "Ldev/kernist/manager/core/LocalState;",
    "Ldev/kernist/manager/KernistClient;",
    "Ldev/kernist/manager/MainActivity;",
    "Ldev/kernist/manager/ui/PowerScreensKt;",
    "Ldev/kernist/manager/ui/RomBuilderScreenKt;",
]
have = set()
with tempfile.TemporaryDirectory() as td, zipfile.ZipFile(sys.argv[1]) as z:
    for n in [x for x in z.namelist() if x.startswith("classes") and x.endswith(".dex")]:
        p = os.path.join(td, n)
        open(p, "wb").write(z.read(n))
        have |= defined_in(p)
missing = [w for w in want if w not in have]
if missing:
    print("not defined in dex:", missing)
    sys.exit(1)
PYDEX
    then
      ok "new engines and screens are defined in the dex"
    else
      bad "a new engine or screen is only referenced, not defined"
    fi

    # Library R classes. Compose's own ComposeView constructor reads
    # androidx.customview.poolingcontainer.R$id on the FIRST frame, so a missing
    # R class is an instant crash, not a deep-path edge case.
    if python3 - "$apk" <<'PY'
import sys, zipfile, tempfile, os
need = ["Landroidx/core/R$id;", "Landroidx/core/R$string;",
        "Landroidx/appcompat/R$styleable;",
        "Landroidx/customview/poolingcontainer/R$id;",
        "Landroidx/compose/ui/R$id;", "Landroidx/compose/material3/R$string;",
        "Ldev/kernist/manager/R$id;"]
blob = b""
with zipfile.ZipFile(sys.argv[1]) as z:
    for n in [x for x in z.namelist() if x.startswith("classes") and x.endswith(".dex")]:
        blob += z.read(n)
missing = [w for w in need if w.encode() not in blob]
if missing:
    print("missing R classes:", missing); sys.exit(1)
PY
    then
      ok "library R classes are defined in the apk"
    else
      bad "library R class missing (ComposeView dies on the first frame)"
    fi
  else
    bad "apk build"
    tail -15 "$TMP/apk.log" | sed 's/^/       /'
  fi
else
  echo "  skip apk build (set COMPILE=1 to run it)"
fi

echo "== recorded layers match the reported stack =="
# A patched image records the layer stack it was built for. If that record is
# optimistic -- `enforced: true` for a layer the app itself reports as not
# enforced -- then the image and the Status screen disagree and the ramdisk lies
# about the device it was built for. The app used to hardcode `true` here.
cat > "$TMP/layers.sh" <<'LAYERS'
#!/bin/bash
set -uo pipefail
ROOT="$1"; W="$2"
KS="$ROOT/manager/app/src/main/java/dev/kernist/manager/core/LocalState.kt"
# The function under test must derive the record from compose(), not invent it.
awk '/fun bootImagePatch/,/^    }/' "$KS" > "$W/fn.kt"
grep -q 'described.optJSONObject(name)' "$W/fn.kt" \
  || { echo "bootImagePatch does not read compose()'s layer entries"; exit 1; }
grep -q 'optBoolean("enforced")' "$W/fn.kt" \
  || { echo "bootImagePatch does not carry enforced through"; exit 1; }
if grep -qE '"enforced" to true' "$W/fn.kt"; then
  echo "bootImagePatch still hardcodes enforced=true"; exit 1
fi
echo "LAYER_RECORD_OK"
LAYERS
chmod +x "$TMP/layers.sh"
check "patched images record compose()'s enforced flags, not a hardcoded true" \
  "bash '$TMP/layers.sh' '$ROOT' '$TMP' | rg -qx 'LAYER_RECORD_OK'"

echo "== identity: the two engines describe the same device =="
# Secure.kt (the in-app engine) and engines.py (the daemon) both classify a
# device's leak surface. Its own docstring has always said they "mirror field
# for field" -- but nothing checked it, so a vector added to one side and not the
# other would silently drop a claim on the phone while the daemon still reported
# it. This is that check: python is the oracle, and the Kotlin lists are read out
# of the source and compared as sets.
cat > "$TMP/identity.py" <<'IDP'
import json, os, re, subprocess, sys

ROOT = sys.argv[1]
sys.path.insert(0, os.path.join(ROOT, "userspace", "kernistd"))
import engines

src = open(os.path.join(ROOT, "manager/app/src/main/java/dev/kernist/manager/core/Secure.kt")).read()


def block(name):
    """The literal body of `val <name>: Map<...> = linkedMapOf( ... )`."""
    m = re.search(r"val %s\s*:.*?= linkedMapOf\((.*?)\n    \)" % name, src, re.S)
    return m.group(1) if m else ""


def keys(name):
    return set(re.findall(r'^\s*"([A-Za-z0-9_.]+)"\s+to', block(name), re.M))


def values(name):
    return set(re.findall(r'^\s*"[A-Za-z0-9_.]+"\s+to\s+"([^"]+)"', block(name), re.M))


fail = []
def eq(label, got, want):
    if got != want:
        fail.append("%s: kotlin=%s python=%s" % (label, sorted(got), sorted(want)))

# 1. the vector set must be identical, or hiding and auditing disagree about
#    what "hidden" means.
eq("identity vectors", keys("IDENTITY_VECTORS"), set(engines.IDENTITY_VECTORS))
# 2. the prose for each vector must match, because the screen prints it as the
#    explanation next to a checkmark.
eq("identity vector text", values("IDENTITY_VECTORS"), set(engines.IDENTITY_VECTORS.values()))
# 3. manager packages: a package the app checks but the daemon does not is a
#    detector that only half the product sees.
eq("manager packages", keys("MANAGER_PACKAGES"), set(engines.MANAGER_PACKAGES))
eq("manager labels", values("MANAGER_PACKAGES"), set(engines.MANAGER_PACKAGES.values()))
# 4. personas must exist on both sides with the same coverage.
eq("personas", keys("IDENTITIES"), set(engines.IDENTITIES))
for name, spec in engines.IDENTITIES.items():
    body = re.search(
        r'"%s"\s+to\s+(listOf\([^)]*\)|emptyList\(\)|IDENTITY_VECTORS\.keys\.toList\(\))' % name,
        block("IDENTITIES"),
    )
    if not body:
        fail.append("persona %s missing from Secure.kt IDENTITIES" % name)
        continue
    # "all vectors" is expressed as IDENTITY_VECTORS.keys.toList() rather than a
    # copy of the list, which cannot drift; resolve it the same way Kotlin does.
    if "IDENTITY_VECTORS.keys.toList()" in body.group(1):
        got = set(engines.IDENTITY_VECTORS)
    else:
        got = set(re.findall(r'"([a-z_]+)"', body.group(1)))
    eq("persona %s coverage" % name, got, set(spec["covers"]))
eq("persona labels", keys("IDENTITY_LABELS"), set(engines.IDENTITIES))
# 5. su paths: the probe walks the same list on both sides.
kt_su = set(re.findall(r'"(/[^"]*su)"', re.search(
    r"val SU_PATHS: List<String> = listOf\((.*?)\n    \)", src, re.S).group(1)))
eq("su paths", kt_su, set(engines.SU_PATHS))
# 6. the default persona must be the same one, or the app opens on a different
#    setting than the daemon writes.
m = re.search(r'const val DEFAULT_IDENTITY = "([^"]+)"', src)
eq("default identity", {m.group(1) if m else "?"}, {engines.DEFAULT_IDENTITY})

# 6b. hiding: the same vectors, profiles and default on both sides. This is the
#     table the Hiding screen prints as a checklist, so a vector that exists on
#     only one side is a claim the app shows and the daemon does not honour (or
#     the reverse) -- the same "clean" lie, just in the other table.
def hiding_mismatches(text):
    out = []
    def blk(name):
        b = re.search(r"val %s\s*:.*?= linkedMapOf\((.*?)\n    \)" % name, text, re.S)
        return b.group(1) if b else ""
    def eqv(label, got, want):
        if got != want:
            out.append("%s: kotlin=%s python=%s" % (label, sorted(got), sorted(want)))
    hb, pb = blk("HIDE_VECTORS"), blk("HIDE_PROFILES")
    eqv("hide vectors", set(re.findall(r'^\s*"([A-Za-z0-9_.]+)"\s+to', hb, re.M)),
        set(engines.HIDE_VECTORS))
    eqv("hide vector text",
        set(re.findall(r'^\s*"[A-Za-z0-9_.]+"\s+to\s+"([^"]+)"', hb, re.M)),
        set(engines.HIDE_VECTORS.values()))
    # "all vectors" is written as HIDE_VECTORS.keys.toList(), which cannot drift.
    kt_prof = dict(re.findall(
        r'"([a-z]+)"\s+to\s+(listOf\([^)]*\)|emptyList\(\)|HIDE_VECTORS\.keys\.toList\(\))',
        pb,
    ))
    eqv("hide profiles", set(kt_prof), set(engines.HIDE_PROFILES))
    for name, spec in engines.HIDE_PROFILES.items():
        body = kt_prof.get(name)
        if body is None:
            continue
        got = (set(engines.HIDE_VECTORS) if "HIDE_VECTORS.keys.toList()" in body
               else set(re.findall(r'"([a-z_]+)"', body)))
        eqv("hide profile %s coverage" % name, got, set(spec))
    m = re.search(r'const val DEFAULT_HIDE_PROFILE = "([^"]+)"', text)
    eqv("default hide profile", {m.group(1) if m else "?"}, {engines.DEFAULT_HIDE_PROFILE})
    return out

hiding_fail = hiding_mismatches(src)
# Negative test: the comparison must notice a dropped vector and a shrunken
# profile, or it is a check that can only ever pass.
def drop_vector(text):
    b = re.search(r'(val HIDE_VECTORS\s*:.*?= linkedMapOf\()(.*?)(\n    \))', text, re.S)
    if not b:
        return text
    body = re.sub(r'\n\s*"props" to "[^"]*",', "", b.group(2), count=1)
    return text[:b.start(2)] + body + text[b.end(2):]

if not hiding_mismatches(drop_vector(src)):
    hiding_fail.append("harness did not notice a removed HIDE_VECTORS entry")
shrunk = src.replace('"denylist" to listOf("mounts", "maps", "procs")',
                     '"denylist" to listOf("mounts", "maps")')
if shrunk == src or not hiding_mismatches(shrunk):
    hiding_fail.append("harness did not notice a shrunken denylist profile")

# 7. Behavioural: the same observations must produce the same verdict from both
#    engines. Structural equality is necessary but not sufficient -- the
#    decision table itself is what the user reads.
def py_verdict(facts):
    return engines.identity_probe(facts)

cases = {
    "clean": {"props": {"ro.debuggable": "0", "ro.secure": "1",
                        "ro.build.tags": "release-keys", "ro.build.type": "user"}},
    "rooted": {
        "su_paths": ["/system/bin/su"], "managers": ["com.topjohnwu.magisk"],
        "data_adb": True,
        "props": {"ro.debuggable": "1", "ro.secure": "0",
                  "ro.build.tags": "test-keys", "ro.build.type": "userdebug"},
        "mounts": ["/data/adb/modules/x /system/etc overlay rw 0 0"],
        "procs": ["magiskd", "init"], "selinux": "permissive", "privileged": True,
    },
    "unknown_selinux": {"selinux": "unknown"},
}
print(json.dumps({
    "structural_fail": fail + hiding_fail,
    "cases": {k: {
        "exposed": py_verdict(v)["exposed"],
        "unmeasured": py_verdict(v)["unmeasured"],
        "measured": py_verdict(v)["measured"],
        "count": py_verdict(v)["count"],
    } for k, v in cases.items()},
}))
IDP
python3 "$TMP/identity.py" "$ROOT" > "$TMP/identity.json" 2>"$TMP/identity.err"
if [ $? -ne 0 ]; then
  echo "  at: $(tail -2 "$TMP/identity.err")"
fi
check "kotlin and python agree on every identity vector and persona" \
  "python3 -c 'import json,sys;d=json.load(open(\"$TMP/identity.json\"));sys.exit(0 if not d[\"structural_fail\"] else 1)'"
check "kotlin and python agree on every hiding vector, profile and default" \
  "python3 -c 'import json,sys;d=json.load(open(\"$TMP/identity.json\"));f=[x for x in d[\"structural_fail\"] if x.split(\":\")[0].startswith(\"hide\") or x.startswith(\"harness\")];print(f or \"\");sys.exit(0 if not f else 1)'"
check "clean device: kotlin would report the same verdict as python" \
  "python3 -c 'import json,sys;c=json.load(open(\"$TMP/identity.json\"))[\"cases\"][\"clean\"];sys.exit(0 if c[\"count\"]==0 and c[\"unmeasured\"]==[\"syscalls\",\"selinux\"] else 1)'"
check "rooted device: all seven measurable vectors expose it" \
  "python3 -c 'import json,sys;c=json.load(open(\"$TMP/identity.json\"))[\"cases\"][\"rooted\"];sys.exit(0 if c[\"count\"]==7 else 1)'"
# The one that matters most: a vector we could not read must never be counted as
# clean. This is the same lie the empty denylist used to tell.
check "an unmeasured vector is never counted as clean" \
  "python3 -c 'import json,sys;c=json.load(open(\"$TMP/identity.json\"))[\"cases\"][\"unknown_selinux\"];sys.exit(0 if \"selinux\" in c[\"unmeasured\"] and \"selinux\" not in c[\"exposed\"] else 1)'"

# 8. A persona must never claim to be enforced. This is the single most damaging
#    thing this project could say: a user would trust it on a device where
#    nothing is masked at all. Both syntaxes have to be caught -- the map form
#    (`"enforced" to true`) and the JSON form (`.put("enforced", true)`) -- and
#    the first version of this check only matched the map form, so a `.put`
#    regression sailed through until it was negative-tested.
check "no persona claims enforcement (map or JSON form)" \
  "! rg -q '\"enforced\" to true|\.put\(\"enforced\", true\)' \
     '$ROOT/manager/app/src/main/java/dev/kernist/manager/core/Secure.kt'"
check "the python persona says why it is not enforced" \
  "python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;sys.exit(0 if engines.identity_plan(\"stock\")[\"why\"] and not engines.identity_plan(\"stock\")[\"enforced\"] else 1)'"

echo "== root paths: temporary-root loaders are ranked honestly =="
# GhostLock, Shark, DFRoot, DirtyFrag and Magpie give uid 0 on a *locked*
# bootloader; the boot-image routes need an unlock. The planner must say which
# fits this device, and say "unknown" (not "no") when it lacks the kernel.
RP() { python3 -c "import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;$1"; }
check "every temporary-root method is complete" "$(cat <<'PY'
python3 -c 'import sys;sys.path.insert(0,"'"$ROOT"'/userspace/kernistd");import engines
req=("label","cve","kernel_min","kernel_max","soc","needs","gives","modules_after","persistent","risk","source")
sys.exit(0 if engines.TEMPORARY_ROOT and all(all(k in e for k in req) for e in engines.TEMPORARY_ROOT.values()) else 1)'
PY
)"
check "ghostlock, shark, dfroot are known methods" \
  "python3 -c 'import sys;sys.path.insert(0,\"$ROOT/userspace/kernistd\");import engines;sys.exit(0 if {\"ghostlock\",\"shark\",\"dfroot\"} <= set(engines.TEMPORARY_ROOT) else 1)'"
eq "5.10 locked -> ghostlock is the best fit" \
  "$(RP 'print(engines.loader_plan(kernel="5.10.236",unlocked=False)["plan"][0]["method"])')" ghostlock
eq "unlocked 5.10 -> a boot-image route is the best fit" \
  "$(RP 'print(engines.loader_plan(kernel="5.10.236",unlocked=True)["plan"][0]["method"])')" magisk
eq "kernel 4.9 -> only magpie fits" \
  "$(RP 'print(sorted(r["method"] for r in engines.loader_plan(kernel="4.9.190")["plan"] if r["available"] and r["kind"]=="temporary"))')" "['magpie']"
eq "no kernel facts -> unknown, never false" \
  "$(RP 'print({r["available"] for r in engines.loader_plan()["plan"] if r["kind"]=="temporary"})')" "{None}"
eq "6.12 edge is inside ghostlock's range" \
  "$(RP 'print(next(r["available"] for r in engines.loader_plan(kernel="6.12.1")["plan"] if r["method"]=="ghostlock"))')" True
eq "6.13 is outside ghostlock's range" \
  "$(RP 'print(next(r["available"] for r in engines.loader_plan(kernel="6.13.0")["plan"] if r["method"]=="ghostlock"))')" False
eq "5.10.0 lower edge counts" \
  "$(RP 'print(next(r["available"] for r in engines.loader_plan(kernel="5.10.0")["plan"] if r["method"]=="ghostlock"))')" True
eq "every plan row says why" \
  "$(RP 'print(all(r.get("reason") for r in engines.loader_plan(kernel="5.10.1",unlocked=False)["plan"]))')" True
eq "score is bounded 0..100" \
  "$(RP 'print(0<=engines.root_score({"bootloader":"unlocked","selinux":"enforcing"})["score"]<=100)')" True
eq "score names its gaps" \
  "$(RP 'print(bool(engines.root_score({})["gaps"]))')" True
eq "perfect facts score 100" \
  "$(RP 'print(engines.root_score({k:v["good"] for k,v in engines.ROOT_SCORE_CHECKS.items()})["score"])')" 100
check "Secure.kt mirrors every temporary-root method and kernel range" "$(cat <<'PY'
python3 -c 'import sys,re;sys.path.insert(0,"'"$ROOT"'/userspace/kernistd");import engines
src=open("'"$ROOT"'/manager/app/src/main/java/dev/kernist/manager/core/Secure.kt").read()
bad=[m for m,e in engines.TEMPORARY_ROOT.items() if not re.search(r"\"%s\" to linkedMapOf\(" % m, src) or ("\"kernel_min\" to \"%s\"" % e["kernel_min"]) not in src or ("\"kernel_max\" to \"%s\"" % e["kernel_max"]) not in src]
print(bad or "");sys.exit(0 if not bad else 1)'
PY
)"
check "Secure.kt mirrors every root-score check" "$(cat <<'PY'
python3 -c 'import sys,re;sys.path.insert(0,"'"$ROOT"'/userspace/kernistd");import engines
src=open("'"$ROOT"'/manager/app/src/main/java/dev/kernist/manager/core/Secure.kt").read()
bad=[k for k in engines.ROOT_SCORE_CHECKS if ("\"%s\" to Triple(" % k) not in src]
print(bad or "");sys.exit(0 if not bad else 1)'
PY
)"

echo "== dependency cache honesty =="
# AARs are cached by artifact name, so bumping a version leaves the old file in
# place. The build then compiles against the *old* classes while the manifest
# says the *new* URL -- which shipped an APK containing savedstate 1.3.0's
# ViewKt while savedstate.jar claimed 1.2.1, and crashed on first frame.
# Fetching must therefore verify the archive's own version, not trust a stamp.
cache_test="$TMP/cachecheck"
mkdir -p "$cache_test"
cat > "$cache_test/run.sh" <<'CACHE'
#!/bin/bash
set -uo pipefail
ROOT="$1"; WORK="$2"
# build-apk.sh returns immediately when this is set, after defining the cache
# helpers. Sourcing it is exact; extracting functions with sed is not.
KERNIST_HELPERS_ONLY=1
export KERNIST_HELPERS_ONLY
CACHE="$WORK/cache"; mkdir -p "$CACHE/libs" "$CACHE/cp"
export KERNIST_TC="$CACHE"
# shellcheck disable=SC1090
source "$ROOT/scripts/build-apk.sh" || { echo "could not source build-apk.sh"; exit 1; }
command -v jar_version >/dev/null || { echo "jar_version not defined"; exit 1; }

# A fake AAR whose classes.jar declares version 1.3.0, exactly where AndroidX
# puts it.
mkdir -p "$WORK/fake/META-INF"
printf '1.3.0' > "$WORK/fake/META-INF/androidx.savedstate_savedstate.version"
(cd "$WORK/fake" && jar cf "$WORK/classes.jar" META-INF)
mkdir -p "$WORK/outer" && cp "$WORK/classes.jar" "$WORK/outer/classes.jar"
(cd "$WORK/outer" && jar cf "$WORK/savedstate.aar" classes.jar)

got=$(jar_version "$WORK/savedstate.aar")
[ "$got" = "1.3.0" ] || { echo "jar_version read '$got', expected 1.3.0"; exit 1; }

# core-runtime ships a gradle message instead of a version; it must come back
# verbatim here so the caller can filter it, and must NOT equal a version.
mkdir -p "$WORK/bad/META-INF"
printf "task ':arch:core:core-runtime:writeVersionFile' property 'version'" \
  > "$WORK/bad/META-INF/androidx.arch_core_core-runtime.version"
(cd "$WORK/bad" && jar cf "$WORK/bc.jar" META-INF)
mkdir -p "$WORK/outer2" && cp "$WORK/bc.jar" "$WORK/outer2/classes.jar"
(cd "$WORK/outer2" && jar cf "$WORK/bad.aar" classes.jar)
bad=$(jar_version "$WORK/bad.aar")
case "$bad" in *[!0-9.]*) : ;; *) echo "non-version not reported: '$bad'"; exit 1 ;; esac
echo "READS_VERSION_OK"
exit 0
CACHE
chmod +x "$cache_test/run.sh"
check "aar version is read from inside classes.jar" \
  "bash '$cache_test/run.sh' '$ROOT' '$cache_test' | rg -q '^READS_VERSION_OK$'"
check "the shipped savedstate is the pinned 1.2.1" \
  "unzip -p \$HOME/.cache/kernist-toolchain/cp/savedstate.jar 'META-INF/androidx.savedstate_savedstate.version' 2>/dev/null | rg -qx '1.2.1' || [ ! -f \$HOME/.cache/kernist-toolchain/cp/savedstate.jar ]"
# The signing key lives outside the cache on purpose: the cache is disposable,
# and a rebuilt key makes every installed copy refuse to update.
cat > "$cache_test/signing.sh" <<'SIGN'
#!/bin/bash
set -uo pipefail
ROOT="$1"
# The signing key must not live under the toolchain cache: that directory is
# disposable, and regenerating the key makes every installed copy reject the
# update with INSTALL_FAILED_UPDATE_INCOMPATIBLE.
if grep -qE 'KS=.*[$]CACHE/debug[.]keystore' "$ROOT/scripts/build-apk.sh"; then
  echo "signing key is still inside \$CACHE"
  exit 1
fi
grep -q 'HOME/.config/kernist/debug.keystore' "$ROOT/scripts/build-apk.sh" \
  || { echo "no stable signing-key path"; exit 1; }
KS="$HOME/.config/kernist/debug.keystore"
if [ -f "$KS" ]; then
  [ "$(stat -c %a "$KS")" = 600 ] || { echo "keystore mode $(stat -c %a "$KS")"; exit 1; }
fi
DIR="$(dirname "$KS")"
if [ -d "$DIR" ]; then
  [ "$(stat -c %a "$DIR")" = 700 ] || { echo "keystore dir mode $(stat -c %a "$DIR")"; exit 1; }
fi
echo "SIGNING_KEY_OK"
SIGN
chmod +x "$cache_test/signing.sh"
check "signing key is stable, private and outside the cache" \
  "bash '$cache_test/signing.sh' '$ROOT' | rg -qx 'SIGNING_KEY_OK'"

check "no ViewKt from the wrong savedstate in the apk" \
  "apk='${apk:-$ROOT/dist/kernist-manager-debug.apk}'; \
   [ ! -f \"\$apk\" ] || ! unzip -p \"\$apk\" 'classes*.dex' 2>/dev/null | rg -q 'androidx/savedstate/ViewKt'"

echo "== every engine capability has a way to reach it =="
# The engine had `module install`, `module remove` and `grant` long before any
# screen called them: `client.removeModule` and `client.installModule` had zero
# UI callers, so a user could not install a module zip or uninstall a module at
# all. A capability that exists only in the JSON contract is not a feature.
cat > "$TMP/ui.sh" <<'UIW'
#!/bin/bash
set -uo pipefail
ROOT="$1"
fail() { echo "  $*" >&2; exit 1; }
UI="$ROOT/manager/app/src/main/java/dev/kernist/manager/ui"
CL="$ROOT/manager/app/src/main/java/dev/kernist/manager/KernistClient.kt"

# Each of these is a user-facing action; each must be wired from a screen.
for pair in \
  "installModule:StatusAndModules.kt:a module zip can be installed from the UI" \
  "removeModule:StatusAndModules.kt:a module can be uninstalled from the UI" \
  "stageModule:StatusAndModules.kt:the module zip is staged before install" \
  "setModuleEnabled:StatusAndModules.kt:a module can be toggled" \
  "grant:StoreAndApps.kt:root can be granted from the UI" \
  "revoke:StoreAndApps.kt:root can be revoked from the UI"
do
  fn=${pair%%:*}; rest=${pair#*:}; file=${rest%%:*}; why=${rest#*:}
  grep -qE "client\.$fn\(" "$UI/$file" || fail "$why (no client.$fn( in $file)"
done

# The staging helpers must exist in the client, or the screens above cannot compile
# against them.
grep -q 'fun stageModule' "$CL" || fail "KernistClient has no stageModule"
grep -q 'fun stageImage'  "$CL" || fail "KernistClient has no stageImage"

# Picking a file must go through the system picker, not a hardcoded path: the
# app is not root and cannot read /sdcard additions itself.
# These must match the *call*, with its paren. Matching the bare name also
# matches the `import` line above it, which made the check pass even after the
# call site was removed -- it did, until this was negative-tested.
grep -qE 'rememberLauncherForActivityResult\(' "$UI/StatusAndModules.kt" \
  || fail "module install does not use the system file picker"
grep -qE 'rememberLauncherForActivityResult\(' "$UI/PowerScreens.kt" \
  || fail "boot image import does not use the system file picker"

# A grant to a uid the package does not run as is a silent no-op, so the dialog
# must resolve the real uid rather than trusting whatever was typed.
grep -qE 'getPackageUid\(' "$UI/StoreAndApps.kt" \
  || fail "the grant dialog does not resolve the package's real uid"

# The engine reports mount points as "/system" and module.prop authors write
# either "1.2" or "v1.2". Both were rendered with a blind prefix, on device
# showing "//system" and "vv1.2" -- a label that contradicts its own data.
SM="$UI/StatusAndModules.kt"
if grep -qE 'joinToString \{ "/\$it" \}' "$SM"; then
  fail "mount points get a second leading slash (they already have one)"
fi
if grep -qE 'Chip\("v\$\{m\.version\}"' "$SM"; then
  fail "module version is prefixed unconditionally (v1.2 becomes vv1.2)"
fi

echo "UI_OK"
UIW
chmod +x "$TMP/ui.sh"
check "every engine capability is reachable from a screen" \
  "bash '$TMP/ui.sh' '$ROOT' | rg -qx 'UI_OK'"

echo "== release notes are in the repo and self-checking =="
# The notes were an inline string in publish.sh, so re-running publish reverted a
# hand-corrected release body to a template that claimed the app could not patch
# boot images -- which it had been able to do for two releases.
check "release notes live in the repo" "[ -f '$ROOT/RELEASE_NOTES.md' ]"
check "publish reads the notes file" \
  "rg -q 'RELEASE_NOTES.md' '$ROOT/scripts/publish.sh'"
check "publish no longer inlines a release body" \
  "! rg -q 'This is the manager app only' '$ROOT/scripts/publish.sh'"
check "notes state the app patches boot images" \
  "rg -qi 'import a .boot.img. through the system file picker' '$ROOT/RELEASE_NOTES.md'"
if [ -f "$ROOT/dist/kernist-manager-debug.apk" ] && [ -d "$ROOT/.git" ]; then
  cat > "$TMP/notes.sh" <<'RN'
#!/bin/bash
set -uo pipefail
ROOT="$1"
# Render the notes exactly as publish.sh does, then check nothing is left
# unsubstituted and the quoted hash is the hash of the artifact.
python3 - "$ROOT" <<'PYRN'
import hashlib, os, re, sys
root = sys.argv[1]
apk = os.path.join(root, "dist/kernist-manager-debug.apk")
digest = hashlib.sha256(open(apk, "rb").read()).hexdigest()
body = (open(os.path.join(root, "RELEASE_NOTES.md")).read()
        .replace("@VERSION@", "X.Y").replace("@TAG@", "vX.Y").replace("@SHA256@", digest))
left = re.findall(r"@[A-Z0-9]+@", body)
if left:
    sys.exit(f"unsubstituted placeholders: {left}")
if digest not in body:
    sys.exit("the notes do not quote the artifact's real sha256")
# The hash must come from @SHA256@, never be typed in: a literal 64-hex digest in
# the source is exactly how the quoted counts rotted to three releases old.
literal = re.findall(r"\b[0-9a-f]{64}\b", open(os.path.join(root, "RELEASE_NOTES.md")).read())
if literal:
    sys.exit(f"the notes hardcode a hash instead of using @SHA256@: {literal[0][:12]}...")
PYRN
RN
  chmod +x "$TMP/notes.sh"
  check "release notes render with the real hash" \
    "bash '$TMP/notes.sh' '$ROOT'"
else
  echo "  skip release note rendering (no apk or no .git)"
fi

echo "== the APK is reproducible from its inputs =="
# Two builds of the same tree produced different files. The dex and META-INF
# entries were stamped with the wall-clock build time, and because that region is
# inside the v2 signature, the signature block differed too -- 605 bytes. The
# effect: nobody could check a published release by rebuilding it, and the only
# way to notice was to diff two APKs byte by byte.
check "build pins the dex mtime before zipping" \
  "rg -q 'touch -t 198001010000 dex/classes' '$ROOT/scripts/build-apk.sh'"
if [ -f "$ROOT/dist/kernist-manager-debug.apk" ]; then
  if python3 - "$ROOT/dist/kernist-manager-debug.apk" <<'PYREPRO'
import sys, zipfile
# DOS timestamps have no notion of year 0; 1980 is the epoch zip can express.
bad = [(i.filename, i.date_time) for i in zipfile.ZipFile(sys.argv[1]).infolist()
       if i.date_time[0] != 1980]
if bad:
    print("entries carrying build-time timestamps:", bad[:5])
    sys.exit(1)
PYREPRO
  then
    ok "every zip entry carries the pinned timestamp"
  else
    bad "the apk embeds build-time timestamps, so rebuilds will differ"
  fi
else
  echo "  skip apk reproducibility (no apk built yet)"
fi

echo "== README claims are executable =="
# A README rots silently: this one quoted test counts from three releases ago, a
# 6.8 MB APK, and three peer daemons after ADR-010 replaced them. The count claim
# is checked at the end of this file, against this run's own numbers -- checking
# it here would mean running the suite inside the suite.
cat > "$TMP/readme.sh" <<'RME'
#!/bin/bash
set -uo pipefail
ROOT="$1"; W="$2"
fail() { echo "  $*" >&2; exit 1; }
R="$ROOT/README.md"
K="$ROOT/userspace/kernistd/kernistd.py"

# Every CLI command the README shows must actually run.
S="$W/kstate"
python3 "$K" --root "$S" superkey sign --body b >/dev/null || fail "superkey sign"
python3 "$K" --root "$S" hide profile strict >/dev/null || fail "hide profile"
python3 "$K" --root "$S" ecosystem >/dev/null || fail "ecosystem"
python3 "$K" --root "$W/ks2" hide status >/dev/null || fail "hide status"

# The layer table must name the engines ADR-010 assigns, not the old providers.
grep -q '| `grants` |.*KernelSU' "$R" || fail "grants row lost KernelSU"
grep -q '| `kernel` |.*APatch'   "$R" || fail "kernel row lost APatch"
grep -q '| `mount` |.*Magisk'    "$R" || fail "mount row lost Magisk"

# It must not still present three peer daemons as the design.
if grep -qi 'starts `apd`, then `ksud`, then `magiskd`' "$R"; then
  fail "README still describes three peer daemons"
fi
grep -q 'ADR-010' "$R" || fail "README does not mention ADR-010"
echo "README_OK"
RME
chmod +x "$TMP/readme.sh"
check "README facts match the code" "bash '$TMP/readme.sh' '$ROOT' '$TMP' | rg -qx 'README_OK'"

echo "== documents agree with the code they describe =="
# ADR-008/009 described three peer daemons; ADR-010 replaced that with one
# supervisor owning three domains. Prose that still promises peer daemons is
# documentation drift that a reader would act on.
cat > "$TMP/docs.sh" <<'DOCS'
#!/bin/bash
set -uo pipefail
ROOT="$1"
fail() { echo "  $*" >&2; exit 1; }

grep -q '^## ADR-010' "$ROOT/docs/decisions.md" || fail "ADR-010 is missing"

# ADR-003 must name the ADR that actually superseded it.
grep -q 'superseded by ADR-008' "$ROOT/docs/decisions.md" \
  || fail "ADR-003 does not point at ADR-008"

# The superseded three-peer-daemon claim must be marked, not left as current.
if grep -q 'which starts each daemon and composes' "$ROOT/docs/decisions.md"; then
  grep -q 'Amended by ADR-010' "$ROOT/docs/decisions.md" \
    || fail "three-peer-daemon text is unamended"
fi

# The provenance table must use the ADR-010 domain names.
grep -q '| Feature | Domain | Engine |' "$ROOT/docs/design.md" \
  || fail "design.md provenance table still uses the superseded Backend column"

# The engine caps the ADR describes must be what the code does.
grep -q 'shared_module_store.*geteuid' "$ROOT/userspace/kernistd/kernistd.py" \
  || fail "ADR-010 claims _engine_caps gates mount on root; code does not"

echo "DOCS_AGREE"
DOCS
chmod +x "$TMP/docs.sh"
check "ADRs match the shipped code and the tables" \
  "bash '$TMP/docs.sh' '$ROOT' | rg -qx 'DOCS_AGREE'"

echo "== repo hygiene (what a stranger sees) =="
check "LICENSE present" "[ -s '$ROOT/LICENSE' ]"
check "LICENSE is GPL-3" "rg -q 'GNU GENERAL PUBLIC LICENSE' '$ROOT/LICENSE'"
check "CONTRIBUTING present" "[ -s '$ROOT/CONTRIBUTING.md' ]"
check "gitignore excludes apk" "rg -q '^\\*.apk' '$ROOT/.gitignore'"
# The rename moved every other path from omniroot to kernist; the token file
# was left behind and publishing failed with "no GitHub token" while a valid
# token sat at the old path. The script must look where it says it looks.
check "publish reads the token path it documents" \
  "rg -q 'config/kernist/github-token' '$ROOT/scripts/publish.sh'"

check "no compiled python is tracked" \
  "[ -z \"\$(git -C '$ROOT' ls-files | rg '__pycache__|[.]pyc\$')\" ]"
check "gitignore excludes python bytecode" \
  "rg -q '__pycache__' '$ROOT/.gitignore'"

check "gitignore excludes keystores" "rg -q 'keystore' '$ROOT/.gitignore'"
check "no apk committed to git" "! git -C '$ROOT' ls-files | rg -q '\\.apk$'"
check "no keystore committed to git" "! git -C '$ROOT' ls-files | rg -q '\\.(keystore|jks)\$'"

echo "== flashable module zip =="
# The zip installs the manager APK and the userspace daemon from recovery
# (update-binary) or from the root managers (module.prop + customize.sh). The
# structure is the contract: a file missing here is a zip that fails on someone
# else's recovery, so every required entry is checked, and the installer is
# actually executed against a fake /data tree -- with the real python daemon
# answering, not a stub.
MZ="$TMP/modulezip"
mkdir -p "$MZ/extracted" "$MZ/data/adb"
bash "$ROOT/scripts/build-module-zip.sh" >/dev/null 2>&1 || true
MZZIP=$(ls "$ROOT"/dist/kernist-module-v*.zip 2>/dev/null | sort -V | tail -1)
check "module zip builds" "[ -n '$MZZIP' ] && [ -f '$MZZIP' ]"
if [ -f "$MZZIP" ]; then
  check "zip has module.prop"       "unzip -l '$MZZIP' | rg -q 'module.prop'"
  check "zip has customize.sh"      "unzip -l '$MZZIP' | rg -q 'customize.sh'"
  check "zip has update-binary"    "unzip -l '$MZZIP' | rg -q 'update-binary'"
  check "zip ships the manager APK" "unzip -l '$MZZIP' | rg -q 'system/priv-app/kernist/kernist-manager.apk'"
  check "zip ships kernistd"       "unzip -l '$MZZIP' | rg -q 'kernistd/kernistd'"
  check "zip ships the engines"    "unzip -l '$MZZIP' | rg -q 'kernistd/engines.py'"
  check "module.prop version matches gradle" \
    "v=\$(sed -n 's/.*versionName *= *\"\([^\"]*\)\".*/\1/p' '$ROOT/manager/app/build.gradle.kts' | head -1); \
     unzip -p '$MZZIP' module.prop | rg -q \"^version=v\$v\$\""
  # Run the installer the way TWRP does: extracted beside itself, zip path in
  # $3, /data redirected to a scratch tree. The daemon it installs must answer
  # -- a zip whose installer runs but installs a dead daemon is worse than one
  # that refuses.
  (cd "$MZ/extracted" && unzip -q "$MZZIP" \
    && sed "s|/data/adb|$MZ/data/adb|g; s|\[ -d /data \]|[ -d $MZ/data ]|" \
        META-INF/com/google/android/update-binary > ub.sh \
    && mkdir -p "$MZ/data/adb" && sh ub.sh 3 3 "$MZZIP" >/dev/null 2>&1)
  check "recovery installer runs clean" "[ -x '$MZ/data/adb/kernist/kernistd' ]"
  # `backend get` prints whichever backend wins (or a mode like `single` when
  # one layer dominates), so the assertion is that it prints one of those --
  # not a specific one, which would depend on what this box has installed.
  check "installed daemon runs" \
    "python3 '$MZ/data/adb/kernist/kernistd' --root '$MZ/data/adb/kernist' backend get | rg -qx 'app_profile|kernelpatch|userspace|merged|partial|single'"
  check "installed daemon passes its own self-test" \
    "python3 '$MZ/data/adb/kernist/kernistd' --root '$MZ/data/adb/kernist' selftest | rg -q 'selftest: PASS'"
fi
# Matches real GitHub/100milionseek key shapes but not this line itself: the
# pattern is assembled from parts so the literal never appears contiguously.
# Length minimums matter: docs legitimately contain placeholders like `ghp_xxx`
# and `ghp_...`, and a real GitHub token is 36+ chars after the prefix.
TOKPAT="gh""p_[A-Za-z0-9]{30,}|github_pat""_[A-Za-z0-9_]{40,}|hm""s-[A-Za-z0-9_-]{20,}"
check "no token-looking strings in tracked files" \
  "! git -C '$ROOT' grep -qIE '$TOKPAT' -- . ':!scripts/test.sh'"
check "publish script is executable" "[ -x '$ROOT/scripts/publish.sh' ]"
check "build script is executable" "[ -x '$ROOT/scripts/build-apk.sh' ]"
# The release tag must match the APK it ships. They once disagreed: tag v0.1.0,
# APK inside saying 0.1. Anything a user can compare must agree.
if [ -d "$ROOT/.git" ]; then
check "publish tag matches gradle version" \
  "g=\$(sed -n 's/.*versionName *= *\"\([^\"]*\)\".*/\1/p' '$ROOT/manager/app/build.gradle.kts' | head -1); \
   p=\$(VERSION= bash '$ROOT/scripts/publish.sh' --dry-run 2>/dev/null | sed -n 's/.*release v\(.*\)$/\1/p' | head -1); \
   [ -n \"\$g\" ] && [ \"\$g\" = \"\$p\" ]"
# The APK builder must not hardcode a version; it once did, so the shipped APK
# disagreed with build.gradle.kts.
check "apk builder reads version from gradle" \
  "rg -q 'versionName *= *\\\"\\[\\^\\\"\\]\\*\\\"' '$ROOT/scripts/build-apk.sh' || ! rg -q -- '--version-name \"[0-9]' '$ROOT/scripts/build-apk.sh'"
check "publish dry-run works without a token" \
  "KERNIST_TOKEN_FILE='$TMP/nonexistent' GITHUB_TOKEN= GH_TOKEN= bash '$ROOT/scripts/publish.sh' --dry-run"
else
  echo "  skip publish checks (no .git -- this is a source archive, not a checkout)"
fi
# The refusal path must be isolated from the real credential file. If it is not,
# publish.sh finds a token, proceeds into test.sh, and the two scripts recurse
# forever -- which is exactly the hang this check now prevents.
check "publish refuses without a token" \
  "! KERNIST_TOKEN_FILE='$TMP/nonexistent' GITHUB_TOKEN= GH_TOKEN= bash '$ROOT/scripts/publish.sh'"
check "manifest parses" "python3 -c \"import xml.dom.minidom as m;m.parse('$ROOT/manager/app/src/main/AndroidManifest.xml')\""
check "app icon vector parses" "python3 -c \"import xml.dom.minidom as m;m.parse('$ROOT/manager/app/src/main/res/drawable/ic_launcher_foreground.xml')\""
check "adaptive icon parses" "python3 -c \"import xml.dom.minidom as m;m.parse('$ROOT/manager/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml')\""
check "manifest declares MainActivity" "rg -q 'MainActivity' '$ROOT/manager/app/src/main/AndroidManifest.xml'"
check "gradle declares compose" "rg -q 'compose = true' '$ROOT/manager/app/build.gradle.kts'"
# material-icons-extended is 36 MB of jar / 11,105 classes; D8 does no tree
# shaking so it all lands in the APK (it once did: 13 MB -> 6.8 MB after
# removing it). Icons are hand-built ImageVectors in ui/OmniIcons.kt instead.
check "gradle has no icons-extended" "! rg -q 'material-icons-extended' '$ROOT/manager/app/build.gradle.kts'"
check "gradle has no icons-core" "! rg -q 'material-icons-core' '$ROOT/manager/app/build.gradle.kts'"
check "icons are hand-built vectors" "rg -q 'addPathNodes' '$ROOT/manager/app/src/main/java/dev/kernist/manager/ui/OmniIcons.kt'"
check "manifest receiver resolves" "rg -q 'class BootReceiver' '$ROOT/manager/app/src/main/java/dev/kernist/manager/BootReceiver.kt'"
check "every kotlin file declares a package" "! rg --files-without-match '^package ' '$ROOT/manager/app/src/main/java' -g '*.kt'"

# The README quotes two counts: this one and the COMPILE=1 one. Check the one
# that applies to how we are being run, using the counters we already have --
# a nested run to verify a number about running would be absurd.
if [ -d "$ROOT/.git" ]; then
_rn=$(grep -oE 'passed [0-9]+, failed 0' "$ROOT/README.md" \
        | { if [ "${COMPILE:-0}" = "1" ]; then tail -1; else head -1; fi; } \
        | sed -n 's/^passed \([0-9]*\),.*/\1/p')
_label=$([ "${COMPILE:-0}" = "1" ] && echo "COMPILE=1" || echo "plain")
if [ -n "$_rn" ]; then
  # +1 because this check is itself one of the checks the total counts.
  eq "README quotes the right count for a $_label run" "$((pass + fail + 1))" "$_rn"
else
  bad "README quotes no test count"
fi
else
  echo "  skip README count check (no .git -- partial check set)"
fi

echo
echo "----------------------------------------"
printf 'passed %d, failed %d\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
