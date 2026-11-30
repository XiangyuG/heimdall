#!/usr/bin/env bash
set -euo pipefail

# Solve each case's dumped SMT (from SMT.sh) with z3 -st and print the
# result and z3's own timing. Set Z3 to use a different z3 binary.
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
z3="${Z3:-$HOME/miniconda3/envs/c2rust/bin/z3}"
[[ -x "$z3" ]] || z3=z3

for case in bashreadline biotop funclatency tcpsynbl fsdist biolatency biostacks; do
    for variant in original optimized; do
        echo "== $case $variant"
        "$z3" -st "$script_dir/$case/$case.$variant.smt2" | grep -E '^(un)?sat|unknown|:time|:total-time'
    done
done
