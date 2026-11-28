#!/usr/bin/env bash
# Seeded and hostile parity gate: every enabled KEM and stateless signature
# scheme goes through the cases in harness/variation_kem_checks.zig and
# harness/variation_sig_checks.zig. Each case compares the raw C library with
# the typed Zig wrapper on seeded inputs and on hostile inputs. The harness runs
# in shards (tools/run-shards.sh) and the build mode is the one `zig build`
# chose. The merged output must name every algorithm the registry lists. A count
# that differs from the registry, or from the 41 KEMs and 221 signatures written
# out here from liboqs 0.16.0, fails the gate, so an algorithm cannot be skipped
# without notice.
#
# OQS_SHARDS sets the shard count (default 4). OQS_VARIATION_CASES sets the cases
# per algorithm and OQS_VARIATION_SEED the run seed. OQS_VARIATION_ONLY (a comma
# separated list of names) runs just those, to try the harness. That run still
# checks every listed name ran, and ends with VARIATION PARITY FILTERED OK, never
# the VARIATION PARITY OK line of a full run.
#
# A mismatch prints one VARIATION MISMATCH line from the harness, with the
# algorithm, case, seed and step, and the variables that repeat that case.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
EXPECTED_KEMS=41
EXPECTED_SIGS=221
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

export OQS_SHARDS="${OQS_SHARDS:-4}"
start=$SECONDS
echo "==> Variations: seeded and hostile parity of every enabled KEM and signature"
bash tools/run-shards.sh variation >"$tmp/out.txt"

kems=$(grep -c '^KEM ' "$tmp/out.txt" || true)
sigs=$(grep -c '^SIG ' "$tmp/out.txt" || true)
ukems=$({ grep '^KEM ' "$tmp/out.txt" || true; } | sort -u | wc -l)
usigs=$({ grep '^SIG ' "$tmp/out.txt" || true; } | sort -u | wc -l)
# BSD wc pads its count with spaces; arithmetic expansion trims it so the
# printed line is the same on macOS and Linux.
kems=$((kems))
sigs=$((sigs))
ukems=$((ukems))
usigs=$((usigs))

reg=$(grep '^REGISTRY ' "$tmp/out.txt" | sort -u || true)
nreg=$(printf '%s\n' "$reg" | grep -c . || true)
nreg=$((nreg))
if [ "$nreg" -ne 1 ]; then
    echo "VARIATION PARITY FAILED: shards disagree on the registry counts, or none printed them: $reg"
    exit 1
fi
settings=$(grep '^SETTINGS ' "$tmp/out.txt" | sort -u || true)
nsettings=$(printf '%s\n' "$settings" | grep -c . || true)
nsettings=$((nsettings))
if [ "$nsettings" -ne 1 ]; then
    echo "VARIATION PARITY FAILED: shards disagree on the cases and the seed, or none printed them: $settings"
    exit 1
fi
rkems=$(printf '%s\n' "$reg" | awk '{print $2}')
rsigs=$(printf '%s\n' "$reg" | awk '{print $3}')
cases=$(printf '%s\n' "$settings" | awk '{print $2}')
seed=$(printf '%s\n' "$settings" | awk '{print $3}')
filtered=no
if printf '%s\n' "$reg" | grep -q FILTERED; then filtered=yes; fi
echo "    ran $kems KEMs ($ukems distinct) and $sigs signatures ($usigs distinct), registry $rkems and $rsigs, $cases cases each, seed $seed"
if [ "$kems" -ne "$ukems" ] || [ "$sigs" -ne "$usigs" ] ||
    [ "$ukems" -ne "$rkems" ] || [ "$usigs" -ne "$rsigs" ] ||
    { [ "$filtered" = no ] && { [ "$ukems" -ne "$EXPECTED_KEMS" ] || [ "$usigs" -ne "$EXPECTED_SIGS" ]; }; }; then
    echo "VARIATION PARITY FAILED: the algorithms that ran differ from the registry or from $EXPECTED_KEMS KEMs and $EXPECTED_SIGS signatures"
    exit 1
fi
if [ "$filtered" = yes ]; then
    echo "VARIATION PARITY FILTERED OK: $ukems KEMs and $usigs signatures, $cases cases each, seed $seed, not the full set"
    exit 0
fi
echo "VARIATION PARITY OK: $ukems KEMs and $usigs signatures, $cases cases each, seed $seed ($((SECONDS - start)) s)"
