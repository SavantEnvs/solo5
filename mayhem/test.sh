#!/usr/bin/env bash
#
# mayhem/test.sh — functional oracle for Solo5's host-side parsers (binaries built by build.sh
# with normal flags). Upstream's own suite (tests/tests.bats) boots unikernels under KVM/seccomp
# and needs the freestanding toolchain, so it cannot run here; its elftool case
# ("too_many_entries elftool") is reproduced below, plus known-answer checks:
#   - solo5-elftool gen-manifest on upstream's tests/*/manifest.json (exact generated C)
#   - solo5-elftool query-abi / query-manifest on committed Solo5 ELFs (exact JSON)
#   - rejection of tests/test_buggyelf/buggyelf.hvt (the elf_load_note min-size check)
#   - the tender ELF loader (elf_load) entry/end on those ELFs
#   - tap_frame.c known answers (mayhem/tests/tap_frame_kat.c)
# Every check compares output, so a no-op program fails it.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

OUT="$SRC/mayhem/out/test"
ELFTOOL="$OUT/solo5-elftool"
ELFLOAD="$OUT/elf_load_main"
KAT="$OUT/tap_frame_kat"
SEEDS="$SRC/mayhem/elftool-query-manifest/testsuite"
for b in "$ELFTOOL" "$ELFLOAD" "$KAT"; do
  [ -x "$b" ] || { echo "missing $b — run mayhem/build.sh first" >&2; emit_ctrf solo5-oracle 0 1; exit 1; }
done
TMP="$(mktemp -d "${TMPDIR:-/tmp}/solo5-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

passed=0 failed=0
ok()  { echo "PASS $1"; passed=$((passed + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
# expect_out <name> <expected stdout> <cmd...>   (exit 0 and exact stdout)
expect_out() {
  local name="$1" exp="$2"; shift 2
  local got rc
  got="$("$@" 2>"$TMP/err")"; rc=$?
  if [ $rc -eq 0 ] && [ "$got" = "$exp" ]; then ok "$name"; else
    bad "$name"; echo "  rc=$rc"; diff <(echo "$exp") <(echo "$got") | sed 's/^/  /'; cat "$TMP/err"; fi
}
# expect_fail <name> <stderr regex> <cmd...>    (non-zero exit and matching diagnostic)
expect_fail() {
  local name="$1" re="$2"; shift 2
  local rc
  "$@" >"$TMP/out" 2>"$TMP/err"; rc=$?
  if [ $rc -ne 0 ] && grep -Eq "$re" "$TMP/err"; then ok "$name"; else
    bad "$name"; echo "  rc=$rc"; cat "$TMP/err"; fi
}
# gen-manifest output minus the version banner (first line)
genmft() { "$ELFTOOL" gen-manifest "$1" "$TMP/mft.c" && tail -n +2 "$TMP/mft.c"; }

expect_out gen-manifest-hello "
#define MFT_ENTRIES 1
#include \"mft_abi.h\"

MFT1_NOTE_DECLARE_BEGIN
{
  .version = MFT_VERSION, .entries = 1,
  .e = {
    { .name = \"\", .type = MFT_RESERVED_FIRST },
  }
}
MFT1_NOTE_DECLARE_END" genmft tests/test_hello/manifest.json

expect_out gen-manifest-net_2if "
#define MFT_ENTRIES 3
#include \"mft_abi.h\"

MFT1_NOTE_DECLARE_BEGIN
{
  .version = MFT_VERSION, .entries = 3,
  .e = {
    { .name = \"\", .type = MFT_RESERVED_FIRST },
    { .name = \"service0\", .type = MFT_DEV_NET_BASIC },
    { .name = \"service1\", .type = MFT_DEV_NET_BASIC },
  }
}
MFT1_NOTE_DECLARE_END" genmft tests/test_net_2if/manifest.json

expect_out gen-manifest-blk "
#define MFT_ENTRIES 2
#include \"mft_abi.h\"

MFT1_NOTE_DECLARE_BEGIN
{
  .version = MFT_VERSION, .entries = 2,
  .e = {
    { .name = \"\", .type = MFT_RESERVED_FIRST },
    { .name = \"storage\", .type = MFT_DEV_BLOCK_BASIC },
  }
}
MFT1_NOTE_DECLARE_END" genmft tests/test_blk/manifest.json

expect_out gen-manifest-maxdevices-count "64" \
  bash -c '"$1" gen-manifest "$2" - | grep -c "\.type = MFT_"' _ "$ELFTOOL" tests/test_mft_maxdevices/manifest.json

# upstream tests.bats "too_many_entries elftool"
expect_fail gen-manifest-too_many_entries "too many entries, maximum 63" \
  "$ELFTOOL" gen-manifest tests/test_too_many_entries/manifest.json /dev/null
printf '{ "type": "solo5.manifest", "version": 1, "devices": [ { "name": "bad name!", "type": "NET_BASIC" } ] }' > "$TMP/badname.json"
expect_fail gen-manifest-invalid-name "name bad name! is not alphanumeric" "$ELFTOOL" gen-manifest "$TMP/badname.json" /dev/null
printf '{ "type": "solo5.manifest", "version": 1, "devices": [ ' > "$TMP/trunc.json"
expect_fail gen-manifest-truncated-json "." "$ELFTOOL" gen-manifest "$TMP/trunc.json" /dev/null

expect_out query-abi-spt '{
  "type": "solo5.abi",
  "target": "spt",
  "version": 2
}' "$ELFTOOL" query-abi "$SEEDS/spt_net2.spt"
expect_out query-abi-hvt '{
  "type": "solo5.abi",
  "target": "hvt",
  "version": 1
}' "$ELFTOOL" query-abi "$SEEDS/hvt_blk.hvt"
expect_out query-abi-buggyelf '{
  "type": "solo5.abi",
  "target": "hvt",
  "version": 3
}' "$ELFTOOL" query-abi tests/test_buggyelf/buggyelf.hvt

expect_out query-manifest-net_2if '{
  "type": "solo5.manifest",
  "version": 1,
  "devices": [
    { "name": "service0", "type": "NET_BASIC" },
    { "name": "service1", "type": "NET_BASIC" }
  ]
}' "$ELFTOOL" query-manifest "$SEEDS/spt_net2.spt"
expect_out query-manifest-blk '{
  "type": "solo5.manifest",
  "version": 1,
  "devices": [
    { "name": "storage", "type": "BLOCK_BASIC" }
  ]
}' "$ELFTOOL" query-manifest "$SEEDS/hvt_blk.hvt"
expect_fail query-manifest-buggyelf-rejected "INV_EXE: phdr\[8\] note does not fall within valid size" \
  "$ELFTOOL" query-manifest tests/test_buggyelf/buggyelf.hvt
expect_fail query-manifest-not-elf "invalid executable|INV_EXE|not.*ELF" "$ELFTOOL" query-manifest tests/test_hello/manifest.json

expect_out elf_load-spt "abi: target=2 version=2
entry=0x100018 end=0x103000" "$ELFLOAD" "$SEEDS/spt_net2.spt"
expect_out elf_load-buggyelf "abi: target=1 version=3
entry=0x100040 end=0x108000" "$ELFLOAD" tests/test_buggyelf/buggyelf.hvt
expect_fail elf_load-not-elf "." "$ELFLOAD" tests/test_hello/manifest.json

# tap_frame known answers: one PASS/FAIL line per check, plus a summary line.
"$KAT" > "$TMP/kat" 2>&1
kp=$(grep -c '^PASS ' "$TMP/kat"); kf=$(grep -c '^FAIL ' "$TMP/kat")
cat "$TMP/kat"
if grep -q '^SUMMARY: 0 failed$' "$TMP/kat" && [ "$kp" -eq 13 ]; then
  passed=$((passed + kp)); failed=$((failed + kf))
else
  passed=$((passed + kp)); failed=$((failed + kf + 1)); echo "FAIL tap_frame_kat (expected 13 PASS + summary)"
fi

emit_ctrf solo5-oracle "$passed" "$failed"
