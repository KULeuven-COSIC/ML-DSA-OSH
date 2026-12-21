#!/usr/bin/env bash
# Reset the core in the middle of an operation, at many points, and check that the next run still gives the KAT result.
#
#   sim/reset_sweep.sh <keygen|sign|verify> [vector_dir] [step] [-DNAME=VALUE ...]
#
# Builds and runs the testbench once without resets (sim/run_verilator.sh), takes the longest operation it reports, then
# runs it again with +reset_at=N for N = 1, 1+step, 1+2*step, ... up to that length: N clocks after start the testbench
# holds rst for 4 clocks and runs the same vector again from the beginning. Every run must report 0 failed; a run that
# has not finished after LIMIT seconds (default 60; the run without resets takes well under one) counts as failed.
# Example: sim/reset_sweep.sh sign KAT 997 -DNUM_TV_44=1 -DNUM_TV_65=1 -DNUM_TV_87=1
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TB="${1:?usage: $0 <keygen|sign|verify> [vector_dir] [step] [-DNAME=VALUE...]}"
VEC="$(cd "${2:-$ROOT/KAT}" && pwd)"
STEP="${3:-997}"
LIMIT="${LIMIT:-60}"
shift $(( $# >= 3 ? 3 : $# ))

"$ROOT/sim/run_verilator.sh" "$TB" "$VEC" "$@" > /dev/null
BUILD="$ROOT/sim/build/verilator_${TB}_$(basename "$VEC")"
cd "$BUILD"
LEN=$(grep -o "completed in *[0-9]* clock cycles" sim.log | grep -o "[0-9]*" | sort -n | tail -1)
[ -n "$LEN" ] || { echo "no operation length in $BUILD/sim.log"; exit 1; }

rm -rf reset && mkdir reset
seq 1 "$STEP" "$LEN" | xargs -P "$(nproc)" -I{} sh -c \
    "timeout $LIMIT obj_dir/Vtb_${TB}_top +reset_at={} > reset/{}.log 2>&1; grep -q 'TEST SUMMARY: .* 0 failed' reset/{}.log || echo {} >> reset/failed.txt"

RUNS=$(ls reset/*.log | wc -l | tr -d ' ')
if [ -s reset/failed.txt ]; then
    HUNG=$(grep -L "TEST SUMMARY" $(sed 's|^|reset/|; s|$|.log|' reset/failed.txt) | wc -l | tr -d ' ')
    echo "RESET SWEEP ${TB}: $(wc -l < reset/failed.txt | tr -d ' ') of ${RUNS} runs failed, ${HUNG} of them did not finish (reset at clock: $(sort -n reset/failed.txt | head -10 | tr '\n' ' ')...)"
    exit 1
fi
echo "RESET SWEEP ${TB}: ${RUNS} runs, a reset every ${STEP} clocks up to clock ${LEN}, 0 failed"
