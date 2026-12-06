#!/usr/bin/env bash
# test.sh - end-to-end checks for omniroot without an Android device.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"
TMP="${TMPDIR:-/tmp}/omniroot-test.$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
ok()   { printf '  ok   %s\n' "$1"; pass=$((pass+1)); }
bad()  { printf '  FAIL %s\n' "$1"; fail=$((fail+1)); }
check(){ if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
eq()   { if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2' want '$3'"; fi; }

P="python3 $ROOT/patch/omniroot-patch.py"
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

echo "== backend decision matrix =="
plan() { $P plan "$1" ${2:+--kernel "$2"} ${3:+--kallsyms "$3"} \
         | python3 -c 'import sys,json;print(json.load(sys.stdin)["backend"])'; }
eq "5.10 -> app_profile"   "$(plan "$TMP/v3.img" 5.10.1)"        app_profile
eq "6.1  -> app_profile"   "$(plan "$TMP/v3.img" 6.1.75)"        app_profile
eq "6.18 -> app_profile"   "$(plan "$TMP/v3.img" 6.18.1)"        app_profile
eq "6.19 -> userspace"     "$(plan "$TMP/v3.img" 6.19.0)"        userspace
eq "7.0  -> userspace"     "$(plan "$TMP/v3.img" 7.0.0)"         userspace
eq "5.4  -> kernelpatch"   "$(plan "$TMP/v0.img" 5.4.200 yes)"   kernelpatch
eq "4.19 -> kernelpatch"   "$(plan "$TMP/v0.img" 4.19.200 yes)"  kernelpatch
eq "3.18 -> kernelpatch"   "$(plan "$TMP/v0.img" 3.18.140 yes)"  kernelpatch
eq "3.10 -> userspace"     "$(plan "$TMP/v0.img" 3.10.100 yes)"  userspace
eq "4.19 no-kallsyms"      "$(plan "$TMP/v0.img" 4.19.200 no)"   userspace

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
spec=u.spec_from_file_location('op','$ROOT/patch/omniroot-patch.py'); m=u.module_from_spec(spec); spec.loader.exec_module(m)
a=m.load('$TMP/v3.img'); b=m.load('$TMP/v3.out')
assert a.kernel()==b.kernel(), 'kernel changed'
assert a.kernel_size==b.kernel_size
\""

echo "== ramdisk entries =="
check "hook script present after patch" \
  "python3 -c \"
import importlib.util as u
spec=u.spec_from_file_location('op','$ROOT/patch/omniroot-patch.py'); m=u.module_from_spec(spec); spec.loader.exec_module(m)
img=m.load('$TMP/v3.out')
names={n for n,_m,_d,_o,_t in m.cpio_iter(m.decompress(img.ramdisk(), img._ramdisk_comp()))}
assert 'sbin/omnihook.sh' in names and 'omniroot/backend' in names, names
assert 'init' in names
\""

echo "== reject non-boot images =="
check "rejects random bytes" "! $P inspect /etc/hostname"
check "rejects vendor_boot"  "printf 'VNDRBOOT' > '$TMP/vb.img'; ! $P inspect '$TMP/vb.img'"

echo "== userspace daemon =="
if [ -f "$ROOT/userspace/omnirootd/omnirootd.py" ]; then
  check "daemon self-test" "python3 $ROOT/userspace/omnirootd/omnirootd.py selftest"
fi

echo "== module converter =="
if [ -f "$ROOT/modules/convert.py" ]; then
  check "converter self-test" "python3 $ROOT/modules/convert.py --selftest"
fi

echo
echo "----------------------------------------"
printf 'passed %d, failed %d\n' "$pass" "$fail"
[ "$fail" -eq 0 ] || exit 1
