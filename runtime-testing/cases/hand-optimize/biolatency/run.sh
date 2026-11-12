#!/usr/bin/env bash
set -euo pipefail
TIMEFORMAT='%R'

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "$script_dir/../../../.." && pwd)"
verifier="$repo_dir/c2rust_translation/verify_equivalence.py"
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
    fi
done

run_variant() {
    local object="$script_dir/biolatency.$1.o" iteration
    for ((iteration = 1; iteration <= 100; iteration++)); do
        { time "$python" -B "$verifier" "$object" "$object" block_rq_complete_btf cgroup_map:array start:hash hists:hash >&3 2>&3; } 3>&2 2>&1
    done
}

if [[ "$selection" == original || "$selection" == both ]]; then
    run_variant original
fi
if [[ "$selection" == optimized || "$selection" == both ]]; then
    run_variant optimized
fi
