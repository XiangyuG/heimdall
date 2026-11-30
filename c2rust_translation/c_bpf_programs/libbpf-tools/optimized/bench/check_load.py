#!/usr/bin/env python3
"""Load/attach check: every program that loads+attaches from the ORIGINAL
object on this kernel must also load+attach from the optimized object.
Each program is tried on its own (bench_runner OBJ 0 PROG), so one failing
program does not mask another. Run as root after `make`.

usage: sudo python3 check_load.py [tool ...]
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BUILD = os.path.join(HERE, "build")
RUNNER = os.path.join(HERE, "bench_runner")
sys.path.insert(0, HERE)
from bench import TOOLS, FS_TARGETS  # noqa: E402

EXTRA = {  # attach targets for placeholder SEC names
    "fsdist": FS_TARGETS + ["-t", "file_read_entry=ext4_file_read_iter", "-t", "file_read_exit=ext4_file_read_iter"],
    "fsslower": FS_TARGETS + ["-t", "file_read_entry=ext4_file_read_iter", "-t", "file_read_exit=ext4_file_read_iter"],
    "funclatency": ["-t", "dummy_fentry=vfs_read", "-t", "dummy_fexit=vfs_read",
                    "-t", "dummy_kprobe=vfs_read", "-t", "dummy_kretprobe=vfs_read"],
}


def programs(obj):
    out = subprocess.run(["llvm-objdump", "-t", obj], capture_output=True, text=True).stdout
    return [f[5] for f in (l.split() for l in out.splitlines())
            if len(f) == 6 and f[1] == "g" and f[2] == "F"]


def ok(obj, prog, opts):
    r = subprocess.run([RUNNER, obj, "1", *opts, prog], capture_output=True, text=True)
    return any(l.startswith("RESULT ") for l in r.stdout.splitlines())


def main():
    tools = sys.argv[1:] or sorted(t for t in TOOLS if os.path.exists(os.path.join(BUILD, f"{t}.opt.o")))
    bad = 0
    for t in tools:
        orig, opt = (os.path.join(BUILD, f"{t}.{k}.o") for k in ("orig", "opt"))
        opts = [o for o in TOOLS[t][2] if True] + EXTRA.get(t, [])
        # perf_event programs need their -P spec; keep only options naming progs we try
        res = []
        for p in programs(orig):
            if not ok(orig, p, opts):
                continue
            good = ok(opt, p, opts)
            res.append((p, good))
            bad += not good
        failed = [p for p, g in res if not g]
        print(f"{t:12s} orig-loadable={len(res):3d} opt-ok={len(res) - len(failed):3d}"
              + (f"  FAILED: {' '.join(failed)}" if failed else ""), flush=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
