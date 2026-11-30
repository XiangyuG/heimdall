#!/usr/bin/env python3
"""Workload generators for the optimized-vs-original benchmark (bench.py).
Each mode runs until killed. Scratch files live under $BENCH_SCRATCH
(default /tmp/bpfbench). The block-IO mode uses O_DIRECT so requests reach
the block layer instead of the page cache.

usage: workload.py MODE [THREADS]
  vfs      buffered read/write on small files (vfs_read/vfs_write/page cache)
  blockio  O_DIRECT 4 KiB random read/write (block layer, irqs); on
           $BENCH_BLKDEV if set (raw device), else on a scratch file
  stat     stat/lstat/fstat/statfs/statx loop
  exec     fork+exec /bin/true loop (exec, exit, capabilities, fork)
  syscall  cheap syscalls (getppid) in a tight loop
  open     open/close loop (vfs_open, slab allocations, mutexes)
  caps     setpriority loop that needs CAP_SYS_NICE (cap_capable), as root
  mixed    vfs + blockio + syscall + exec, one each
"""
import mmap
import os
import random
import subprocess
import sys
import threading

SCRATCH = os.environ.get("BENCH_SCRATCH", "/tmp/bpfbench")


def vfs(i):
    path = os.path.join(SCRATCH, f"vfs.{os.getpid()}.{i}")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o600)
    buf = b"x" * 4096
    while True:
        for _ in range(64):
            os.pwrite(fd, buf, random.randrange(256) * 4096)
            os.pread(fd, 4096, random.randrange(256) * 4096)


def blockio(i):
    dev = os.environ.get("BENCH_BLKDEV")
    if dev:  # raw block device (bench.py sets up a tmpfs-backed loop device)
        fd = os.open(dev, os.O_RDWR | os.O_DIRECT)
        size = os.lseek(fd, 0, os.SEEK_END)
        buf = mmap.mmap(-1, 4096)
        nblk = size // 4096
        while True:
            off = random.randrange(nblk) * 4096
            if random.random() < 0.5:
                os.preadv(fd, [buf], off)
            else:
                os.pwritev(fd, [buf], off)
    path = os.path.join(SCRATCH, f"blk.{i}")
    size = 64 << 20
    if not os.path.exists(path) or os.path.getsize(path) < size:
        with open(path, "wb") as f:
            f.write(os.urandom(1 << 20) * 64)
            f.flush()
            os.fsync(f.fileno())
    fd = os.open(path, os.O_RDWR | os.O_DIRECT)
    buf = mmap.mmap(-1, 4096)  # page aligned
    buf.write(os.urandom(4096))
    nblk = size // 4096
    while True:
        off = random.randrange(nblk) * 4096
        if random.random() < 0.5:
            os.preadv(fd, [buf], off)
        else:
            os.pwritev(fd, [buf], off)


def stat(i):
    path = os.path.join(SCRATCH, f"stat.{i}")
    open(path, "w").close()
    fd = os.open(path, os.O_RDONLY)
    while True:
        os.stat(path)
        os.lstat(path)
        os.fstat(fd)
        os.statvfs(SCRATCH)


def exec_(i):
    while True:
        subprocess.call(["/bin/true"])


def syscall(i):
    while True:
        for _ in range(1000):
            os.getppid()


def open_(i):
    path = os.path.join(SCRATCH, f"open.{i}")
    open(path, "w").close()
    while True:
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)


def caps(i):
    # as root: lowering the nice value needs CAP_SYS_NICE, so every
    # setpriority(..., 0) after (..., 1) goes through cap_capable()
    while True:
        for _ in range(1000):
            os.setpriority(os.PRIO_PROCESS, 0, 1)
            os.setpriority(os.PRIO_PROCESS, 0, 0)


MODES = {"caps": caps, "vfs": vfs, "blockio": blockio, "stat": stat, "exec": exec_,
         "syscall": syscall, "open": open_}


def main():
    mode = sys.argv[1]
    threads = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    os.makedirs(SCRATCH, exist_ok=True)
    if mode == "mixed":
        fns = [vfs, blockio, syscall, exec_]
    else:
        fns = [MODES[mode]] * threads
    # processes, not threads: avoid the GIL serializing syscalls
    pids = []
    for i, fn in enumerate(fns):
        pid = os.fork()
        if pid == 0:
            try:
                fn(i)
            finally:
                os._exit(0)
        pids.append(pid)
    for pid in pids:
        os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
