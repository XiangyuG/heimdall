# eBPF source optimizer

A conservative Python source transformer. Clang supplies a typed C AST using
`-fsyntax-only -Xclang -ast-dump=json`. It does **not** compile BPF, invoke
Heimdall, prove equivalence, or collect timings. Output is a source-level
optimization candidate; fewer BPF branches or faster verification are not guaranteed.

Requires Python 3.10+ and Clang with support for parsing the BPF target. No Python
packages are required. `--clang` or `BPF_CLANG` selects Clang; otherwise Homebrew
LLVM or `clang` on PATH is used. Default include directories point to this
repository's runtime-testing headers and libbpf-tools sources.

```sh
python3 heimdall/ebpf-optimizer/optimize.py input.bpf.c \
  --output input.optimized.bpf.c

# Additional preprocessing/target options follow --.
python3 heimdall/ebpf-optimizer/optimize.py input.bpf.c \
  --output input.optimized.bpf.c -- -I/path/to/headers -DNAME=1
```

If your current directory is the inner `heimdall` repository, use
`python3 ebpf-optimizer/optimize.py` instead. Quote includes remain in the output;
place the companion alongside the input or supply the input directory as an
include path when using the companion elsewhere.

The input is never overwritten. Existing output/report paths are rejected. With
no `--output`, `input.bpf.c` produces `input.bpf.optimized.c`. A JSON report is
written to `OUTPUT.report.json` (override with `--report`). An unchanged companion
is written when no supported transformation is found.

## Line-based reporting

```text
Applied:
  /path/input.bpf.c:31 → /path/input.optimized.bpf.c:31
  /path/input.bpf.c:108–109 → /path/input.optimized.bpf.c:106
Skipped:
  /path/input.bpf.c:92–93
    Reason: pointer or memory guard; access is preserved
```

`applied` entries contain original `input_lines`, final `output_lines`, and the
original `conditional_lines` covered by the replacement. Larger algorithm
replacements can encompass several conditionals. `skipped` entries identify
retained conditionals and reasons. An enclosing guard can be retained while an
expression inside it is rewritten; the report explicitly distinguishes this.
Line ranges are inclusive. Unrelated nonconditional statements are not listed.

## Structure and current coverage

- `frontend.py`: parsing, declaration identities, resolved types, source offsets.
- `analysis.py`: conservative initialization and evaluation-safety checks.
- `ir.py`: expression and source-edit records.
- `rules/scalars.py`: comparisons, equality-chain aggregation, Boolean composition,
  unsigned ternaries, and masked scalar selection.
- `rules/logarithm.py`: whole-body recognition of the observed 32/64-bit log2 pair,
  ignoring whitespace/comments and local/function names. Other algorithms are skipped.
- `engine.py`: recursive composition, scalar assignment/clamp recognition,
  disjoint edit application, and original-to-output line mapping.
- `optimize.py`: CLI and text/JSON reports.

Integer comparison lowering preserves the AST's operand conversions and uses
full-domain unsigned 64-bit formulas. Signed comparisons bias sign-extended
operands before unsigned comparison. Selections initially support unsigned
scalar results. GNU statement expressions introduce scoped temporaries so operands
are evaluated once. Related expression rules compose recursively before one
source edit is emitted; this version does not implement a global fixed-point
range-analysis engine or optimization search.

Scalar references must be definitely initialized, nonvolatile locals/parameters
whose addresses are not taken. Eager evaluation is restricted to supported
integer operations. Fixed in-bounds byte-array reads are supported for initialized
local arrays, including a narrowly recognized direct call to BPF helper 16,
`bpf_get_current_comm(&array, sizeof(array))`; its documented buffer-fill contract
is in `runtime-testing/include/bpf/bpf_helper_defs.h`.

Pointer guards, conditional helper calls, volatile/atomic accesses, unknown
memory accesses, general signed arithmetic, division, and shifts are not eagerly
evaluated. Loops/switches are retained without descending into their bodies;
functions containing backward/indirect gotos are skipped. Forward gotos retain
their control flow and initialization facts are reset at labels. Macro constants can be read, but operators
spelled inside macro expansions are not rewritten. Included functions are not
edited. The log2 rule is deliberately narrower than a general algorithm recognizer.

These conservative boundaries may leave optimizable code unchanged. There is no
claim of complete conditional elimination or kernel-verifier acceptance.

## Parser regression checks

```sh
python3 heimdall/ebpf-optimizer/test_optimizer.py
```

The checks exercise source transformation, skip boundaries, reports, and parsing
of generated C only. They do not compile object files or invoke a verifier.
