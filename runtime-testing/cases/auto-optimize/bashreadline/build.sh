#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "$script_dir/../../../.." && pwd)"
clang="${BPF_CLANG:-}"
if [[ -z "$clang" ]]; then
    if [[ -x /opt/homebrew/opt/llvm/bin/clang ]]; then
        clang=/opt/homebrew/opt/llvm/bin/clang
    else
        clang=clang
    fi
fi

for variant in original optimized; do
    "$clang" -target bpfel -O2 -g -D__TARGET_ARCH_x86 \
        -I "$repo_dir/runtime-testing/include" \
        -c "$script_dir/bashreadline.$variant.bpf.c" \
        -o "$script_dir/bashreadline.$variant.o"
done
