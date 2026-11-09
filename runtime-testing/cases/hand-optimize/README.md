# Hand-optimized verification cases

Each case contains a complete original/optimized C source pair, a `build.sh`
script, and a `run.sh` script for repeated Heimdall self-equivalence checks.

| Case | Build script | Run script | Verified entry point |
| --- | --- | --- | --- |
| [bashreadline](bashreadline/) | [build.sh](bashreadline/build.sh) | [run.sh](bashreadline/run.sh) | `printret` |
| [biotop](biotop/) | [build.sh](biotop/build.sh) | [run.sh](biotop/run.sh) | `blk_account_io_done` |
| [biolatency](biolatency/) | [build.sh](biolatency/build.sh) | [run.sh](biolatency/run.sh) | `block_rq_complete_btf` |
| [biostacks](biostacks/) | [build.sh](biostacks/build.sh) | [run.sh](biostacks/run.sh) | `blk_account_io_done` |
| [fsdist](fsdist/) | [build.sh](fsdist/build.sh) | [run.sh](fsdist/run.sh) | `file_read_exit` |
| [funclatency](funclatency/) | [build.sh](funclatency/build.sh) | [run.sh](funclatency/run.sh) | `dummy_kretprobe` |
| [tcpsynbl](tcpsynbl/) | [build.sh](tcpsynbl/build.sh) | [run.sh](tcpsynbl/run.sh) | `tcp_v4_syn_recv_kprobe` |

## Build and run a case

From the repository root, enter this directory and select a case:

```bash
cd runtime-testing/cases/hand-optimize
case_name=bashreadline

# Compile both source variants once, before collecting timings.
"./$case_name/build.sh"

# Original against original, repeated 100 times.
"./$case_name/run.sh" original

# Optimized against optimized, repeated 100 times.
"./$case_name/run.sh" optimized
```

Replace `bashreadline` with any case in the table. To run both variants in one
invocation:

```bash
"./$case_name/run.sh" both
```

Omitting the argument also selects `both`: 100 original checks followed by 100
optimized checks, for 200 verifier invocations total. Each invocation starts a
fresh Python process and calls `c2rust_translation/verify_equivalence.py`
directly on the entry point listed above. The scripts stop if a command fails.

The verifier's standard output and standard error remain visible. The runners
do not generate timing summaries, result files, or graphs. Apply your own
external timing or output redirection to the `run.sh` commands as needed;
compilation is a separate step.

## Files and environment

Each case's sources are named `<case>.original.bpf.c` and
`<case>.optimized.bpf.c`. Building produces the corresponding `.original.o`
and `.optimized.o` files in that case directory. Build flags are
`-target bpfel -O2 -g -D__TARGET_ARCH_x86`, using `runtime-testing/include`.

Use a Clang build with the BPF backend and a Python environment with Heimdall's
dependencies installed. Optional executable overrides are:

```bash
BPF_CLANG=/path/to/clang "./$case_name/build.sh"
PYTHON=/path/to/python "./$case_name/run.sh" original
```

By default, the build script uses `/opt/homebrew/opt/llvm/bin/clang` when
available, otherwise `clang` from `PATH`. The runner uses
`~/miniconda3/envs/c2rust/bin/python` when available, otherwise `python3` from
`PATH`. Scripts resolve repository paths relative to their own locations, so
they can also be invoked from other working directories.

The `results-100/` directory contains retained earlier results; it is separate
from these case runners.
