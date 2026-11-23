#!/usr/bin/env bash
set -euo pipefail

# Run from any directory, including inside tmux for a long unattended run.
# PYTHON and BPF_CLANG, when set, are inherited by the case scripts.
if [[ "${1:-}" == --help && $# -eq 1 ]]; then
    cat <<'USAGE'
Usage: run_all.sh

Build and check all seven auto-optimize cases in sequence. Each case's
original and optimized variants run 100 checks each. Complete timings replace
<case>-<variant>.txt beside this script. Run inside tmux to keep it going after
disconnecting; set PYTHON or BPF_CLANG to override the case script defaults.
USAGE
    exit 0
fi
if [[ $# -ne 0 ]]; then
    echo "Usage: $0 [--help]" >&2
    exit 2
fi

export LC_ALL=C
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cases=(bashreadline biotop funclatency tcpsynbl fsdist biolatency biostacks)

# Check all scripts before starting any build or measurement.
for program in "${cases[@]}"; do
    for action in build run; do
        script="$script_dir/$program/$action.sh"
        if [[ ! -f "$script" || ! -x "$script" ]]; then
            echo "Missing or non-executable script: $script" >&2
            exit 1
        fi
    done
done

temp_file=
trap 'if [[ -n "$temp_file" ]]; then rm -f -- "$temp_file"; fi' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

completed=0
for program in "${cases[@]}"; do
    case_dir="$script_dir/$program"
    echo "Building $program" >&2
    if "$case_dir/build.sh" >/dev/null 2>&1; then
        :
    else
        status=$?
        echo "Build failed: $program (exit $status)" >&2
        exit "$status"
    fi

    for variant in original optimized; do
        target="$script_dir/$program-$variant.txt"
        temp_file="$(mktemp "$script_dir/.$program-$variant.txt.XXXXXX")"
        echo "Checking $program $variant (100 runs)" >&2
        if "$case_dir/run.sh" "$variant" >"$temp_file" 2>/dev/null; then
            :
        else
            status=$?
            echo "Check failed: $program $variant (exit $status)" >&2
            exit "$status"
        fi

        if ! awk '
            { if ($0 !~ /^([0-9]+([.][0-9]*)?|[.][0-9]+)$/) bad = 1; count++ }
            END { exit (bad || count != 100) }
        ' "$temp_file"; then
            echo "Invalid timings: $program $variant (expected 100 nonnegative numeric lines)" >&2
            exit 1
        fi

        mv -f -- "$temp_file" "$target"
        temp_file=
        completed=$((completed + 1))
        echo "Saved $target" >&2
    done
done

echo "Completed $completed variants, 100 checks each ($((completed * 100)) checks)." >&2
