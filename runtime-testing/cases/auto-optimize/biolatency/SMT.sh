#!/usr/bin/env bash
set -euo pipefail

# Dump the SMT-LIB2 query that verify_equivalence.py checks when verifying
# each variant against itself (same arguments as run.sh, single run, untimed).
# Writes biolatency.<variant>.smt2 beside this script.

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dumper="$script_dir/../smt_dump.py"
python="${PYTHON:-}"
if [[ -z "$python" ]]; then
    if [[ -x "$HOME/miniconda3/envs/c2rust/bin/python" ]]; then
        python="$HOME/miniconda3/envs/c2rust/bin/python"
    else
        python=python3
    fi
fi

selection="${1:-both}"
if [[ $# -gt 1 || "$selection" != original && "$selection" != optimized && "$selection" != both ]]; then
    echo "Usage: $0 [original|optimized|both]" >&2
    exit 2
fi

for variant in original optimized; do
    if [[ "$selection" == "$variant" || "$selection" == both ]]; then
        object="$script_dir/biolatency.$variant.o"
        if [[ ! -f "$object" ]]; then
            echo "Missing $object; run $script_dir/build.sh first." >&2
            exit 1
        fi
        "$python" -B "$dumper" "$script_dir/biolatency.$variant.smt2" \
            "$object" "$object" block_rq_complete_btf cgroup_map:array start:hash hists:hash
    fi
done
