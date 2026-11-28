#!/usr/bin/env bash
# Test of tools/variations.sh itself, run by `zig build test`. A run limited to
# five fast algorithms (two KEMs, three signatures) must exit 0, report that it
# ran all five, and end with VARIATION PARITY FILTERED OK. It must never print
# the VARIATION PARITY OK line of a full run, so a filtered run cannot pass for
# the gate. A name that is not an algorithm must fail the run. It needs
# zig-out/bin/variation, which the build step installs first.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
out="$(mktemp)"
bad="$(mktemp)"
trap 'rm -f "$out" "$bad"' EXIT

OQS_SHARDS=2 OQS_VARIATION_CASES=2 OQS_VARIATION_ONLY="ML-KEM-512,HQC-1,ML-DSA-44,Falcon-512,MAYO-1" bash tools/variations.sh >"$out" 2>/dev/null
rc=$?
cat "$out"

fail() {
    echo "VARIATIONS FILTERED TEST FAILED: $1"
    exit 1
}
[ "$rc" -eq 0 ] || fail "the filtered run exited $rc, not 0"
grep -q 'VARIATION PARITY FILTERED OK' "$out" || fail "no VARIATION PARITY FILTERED OK line"
if grep -q 'VARIATION PARITY OK:' "$out"; then fail "a filtered run printed the VARIATION PARITY OK line of a full run"; fi
grep -q 'ran 2 KEMs (2 distinct) and 3 signatures (3 distinct), registry 2 and 3, 2 cases each' "$out" || fail "the run did not cover all five algorithms"

# A name that no algorithm has must fail, so a typo cannot pass as a complete filtered run.
OQS_SHARDS=2 OQS_VARIATION_CASES=1 OQS_VARIATION_ONLY="ML-KEM-512,No-Such-Algorithm" bash tools/variations.sh >"$bad" 2>/dev/null
[ "$?" -ne 0 ] || fail "a run that names a missing algorithm exited 0"
if grep -q 'FILTERED OK' "$bad"; then fail "a run that names a missing algorithm printed a FILTERED OK line"; fi
echo "VARIATIONS FILTERED TEST OK"
