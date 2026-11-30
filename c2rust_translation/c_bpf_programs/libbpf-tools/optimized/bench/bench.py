#!/usr/bin/env python3
"""Original vs. optimized libbpf-tools benchmark.

For each tool: compile ../../<tool>.bpf.c (original) and ../<tool>.bpf.c
(optimized) with identical flags, start the tool's workload, then alternate
original/optimized runs of bench_runner (A B A B ...) while the same workload
keeps running, so both see the same conditions. Per program the metric is
the kernel's own ns/run (sum run_time_ns / sum run_cnt over all reps).

Tool-level speedup weights each program by the ORIGINAL's event counts:
    speedup = sum_p cnt_orig[p]*ns_orig[p] / sum_p cnt_orig[p]*ns_opt[p]
i.e. "time the original spent / time the optimized would spend on the same
event mix", so a program whose run count differs between reps (workload
noise) does not skew the comparison.

Must run as root (sudo) with kernel.bpf_stats_enabled=1.

usage: sudo python3 bench.py [--seconds S] [--reps R] [--only t1,t2] [--base-only]
"""
import argparse
import json
import os
import signal
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OPT_DIR = os.path.dirname(HERE)
ORIG_DIR = os.path.dirname(OPT_DIR)
WL_DIR = os.path.join(ORIG_DIR, "workloads")
BUILD = os.path.join(HERE, "build")
RESULTS = os.path.join(HERE, "results")
RUNNER = os.path.join(HERE, "bench_runner")
CFLAGS = ["-target", "bpf", "-D__TARGET_ARCH_x86", "-I/usr/include/x86_64-linux-gnu",
          "-O2", "-g", "-Wall", "-Wno-unused-function", "-Wno-unused-variable"]

PY = sys.executable
W = lambda *a: [PY, os.path.join(HERE, "workload.py"), *a]
L = lambda s: [PY, os.path.join(WL_DIR, s)]

FS_TARGETS = ["-t", "file_read_fentry=ext4_file_read_iter", "-t", "file_read_fexit=ext4_file_read_iter",
              "-t", "file_write_fentry=ext4_file_write_iter", "-t", "file_write_fexit=ext4_file_write_iter",
              "-t", "file_open_fentry=ext4_file_open", "-t", "file_open_fexit=ext4_file_open",
              "-t", "file_sync_fentry=ext4_sync_file", "-t", "file_sync_fexit=ext4_sync_file"]
FS_PROGS = ["file_read_fentry", "file_read_fexit", "file_write_fentry", "file_write_fexit",
            "file_open_fentry", "file_open_fexit", "file_sync_fentry", "file_sync_fexit"]
SCHED = L("sched_stress.py")
NET = L("network_loop.py")

# tool -> (programs, workload argv, extra runner options)
TOOLS = {
    "bindsnoop":   (["ipv4_bind_entry", "ipv4_bind_exit", "ipv6_bind_entry", "ipv6_bind_exit"], L("listen_loop.py"), []),
    "biolatency":  (["block_rq_insert_btf", "block_rq_issue_btf", "block_rq_complete_btf"], W("blockio", "4"), []),
    "biopattern":  (["handle__block_rq_complete"], W("blockio", "4"), []),
    "biosnoop":    (["blk_account_io_start", "blk_account_io_merge_bio", "block_rq_insert", "block_rq_issue", "block_rq_complete"], W("blockio", "4"), []),
    "biostacks":   (["blk_account_io_start", "blk_account_io_done", "blk_account_io_merge_bio"], W("blockio", "4"), []),
    "biotop":      (["blk_mq_start_request", "blk_account_io_start", "blk_account_io_done"], W("blockio", "4"), []),
    "bitesize":    (["block_rq_issue"], W("blockio", "4"), []),
    "cachestat":   (["fentry_add_to_page_cache_lru", "fentry_mark_page_accessed", "fentry_account_page_dirtied", "fentry_mark_buffer_dirty"], W("vfs", "4"), []),
    "capable":     (["kprobe__cap_capable_entry", "kprobe__cap_capable_exit"], W("caps", "4"), []),
    "cpudist":     (["sched_switch_btf"], SCHED, []),
    "cpufreq":     (["cpu_frequency", "do_sample"], SCHED, ["-P", "do_sample=clock:999"]),
    "execsnoop":   (["tracepoint__syscalls__sys_enter_execve", "tracepoint__syscalls__sys_exit_execve"], W("exec", "4"), []),
    "exitsnoop":   (["sched_process_exit"], W("exec", "4"), []),
    "filetop":     (["vfs_read_entry", "vfs_write_entry"], W("vfs", "4"), []),
    "fsdist":      (FS_PROGS, W("vfs", "4"), FS_TARGETS),
    "fsslower":    (FS_PROGS, W("vfs", "4"), FS_TARGETS),
    "funclatency": (["dummy_fentry", "dummy_fexit"], W("vfs", "4"), ["-t", "dummy_fentry=vfs_read", "-t", "dummy_fexit=vfs_read"]),
    "futexctn":    (["futex_enter", "futex_exit"], L("futex_contention.py"), []),
    "hardiqs":     (["irq_handler_entry_btf", "irq_handler_exit_btf"], W("mixed"), []),
    "klockstat":   (["mutex_lock", "mutex_lock_exit", "mutex_trylock_exit", "mutex_lock_interruptible", "mutex_lock_interruptible_exit",
                     "mutex_lock_killable", "mutex_lock_killable_exit", "mutex_unlock", "down_read", "down_read_exit",
                     "down_read_trylock_exit", "down_read_interruptible", "down_read_interruptible_exit", "down_read_killable",
                     "down_read_killable_exit", "up_read", "down_write", "down_write_exit", "down_write_trylock_exit",
                     "down_write_killable", "down_write_killable_exit", "up_write"], W("open", "4"), []),
    "llcstat":     (["on_cache_miss", "on_cache_ref"], W("mixed"), ["-P", "on_cache_miss=hw:3:1000", "-P", "on_cache_ref=hw:2:1000"]),
    "mountsnoop":  (["mount_entry", "mount_exit", "umount_entry", "umount_exit"], ["bash", os.path.join(WL_DIR, "mount_loop.sh")], []),
    "offcputime":  (["sched_switch"], SCHED, []),
    "profile":     (["do_perf_event"], SCHED, ["-P", "do_perf_event=clock:999"]),
    "runqlat":     (["sched_wakeup", "sched_wakeup_new", "sched_switch"], SCHED, []),
    "runqlen":     (["do_sample"], SCHED, ["-P", "do_sample=clock:999"]),
    "runqslower":  (["sched_wakeup", "sched_wakeup_new", "sched_switch"], SCHED, []),
    "sigsnoop":    (["kill_entry", "kill_exit", "tkill_entry", "tkill_exit", "tgkill_entry", "tgkill_exit"], L("signal_loop.py"), []),
    "slabratetop": (["kmem_cache_alloc"], W("open", "4"), []),
    "softirqs":    (["softirq_entry_btf", "softirq_exit_btf"], W("mixed"), []),
    "solisten":    (["inet_listen_fexit"], L("listen_loop.py"), []),
    "statsnoop":   (["handle_statfs_entry", "handle_statfs_return", "handle_newstat_entry", "handle_newstat_return",
                     "handle_statx_entry", "handle_statx_return", "handle_newfstat_entry", "handle_newfstat_return",
                     "handle_newfstatat_entry", "handle_newfstatat_return", "handle_newlstat_entry", "handle_newlstat_return"],
                    W("stat", "4"), []),
    "syncsnoop":   (["tracepoint__syscalls__sys_enter_sync", "tracepoint__syscalls__sys_enter_fsync",
                     "tracepoint__syscalls__sys_enter_fdatasync", "tracepoint__syscalls__sys_enter_msync",
                     "tracepoint__syscalls__sys_enter_sync_file_range", "tracepoint__syscalls__sys_enter_syncfs"],
                    L("sync_loop.py"), []),
    "syscount":    (["sys_enter", "sys_exit"], W("syscall", "4"), []),
    "tcpconnect":  (["tcp_v4_connect", "tcp_v4_connect_ret", "tcp_v6_connect", "tcp_v6_connect_ret"], NET, []),
    "tcpconnlat":  (["fentry_tcp_v4_connect", "fentry_tcp_v6_connect", "fentry_tcp_rcv_state_process", "tcp_destroy_sock"], NET, []),
    "tcplife":     (["inet_sock_set_state"], NET, []),
    "tcprtt":      (["tcp_rcv"], NET, []),
    "tcpstates":   (["handle_set_state"], NET, []),
    "tcpsynbl":    (["tcp_v4_syn_recv_kprobe", "tcp_v6_syn_recv_kprobe"], NET, []),
    "tcptop":      (["tcp_sendmsg", "tcp_cleanup_rbuf"], NET, []),
    "tcptracer":   (["tcp_v4_connect", "tcp_v4_connect_ret", "tcp_v6_connect", "tcp_v6_connect_ret",
                     "entry_trace_close", "enter_tcp_set_state", "exit_inet_csk_accept"], NET, []),
    "vfsstat":     (["fentry_vfs_read", "fentry_vfs_write", "fentry_vfs_fsync", "fentry_vfs_open", "fentry_vfs_create",
                     "fentry_vfs_unlink", "fentry_vfs_mkdir", "fentry_vfs_rmdir"], W("vfs", "4"), []),
    "wakeuptime":  (["sched_switch", "sched_wakeup"], SCHED, []),
}


def compile_obj(src, out):
    r = subprocess.run(["clang", *CFLAGS, "-I", ORIG_DIR, "-c", src, "-o", out],
                       capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"compile {src} failed:\n{r.stderr[-3000:]}")
    give_back(out)


def give_back(path):
    """Files created under sudo are handed back to the invoking user."""
    if "SUDO_UID" in os.environ:
        os.chown(path, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))


def run_once(obj, seconds, progs, opts):
    r = subprocess.run([RUNNER, obj, str(seconds), *opts, *progs],
                       capture_output=True, text=True, timeout=seconds + 60)
    res, skips = {}, {}
    for line in r.stdout.splitlines():
        f = line.split()
        if f and f[0] == "RESULT":
            res[f[1]] = (int(f[2]), int(f[3]))
        elif f and f[0] == "SKIP":
            skips[f[1]] = f[2]
        elif f and f[0] == "OUTPUT":
            kv = dict(x.split("=") for x in f[1:])
            res["__out"] = (int(kv["records"]), int(kv["lost"]))
    if r.returncode and not res:
        raise RuntimeError(f"runner failed on {obj}: {r.stderr.strip()[-800:]}")
    return res, skips


LOOP_IMG = "/dev/shm/bpfbench_loop.img"


def setup_loopdev():
    """A 256 MiB tmpfs-backed loop device: the block-layer tools then see
    tens of thousands of requests per second instead of the few hundred a
    spinning disk delivers. Removed again by teardown_loopdev()."""
    subprocess.run(["truncate", "-s", "256M", LOOP_IMG], check=True)
    return subprocess.run(["losetup", "-f", "--show", LOOP_IMG], check=True,
                          capture_output=True, text=True).stdout.strip()


def teardown_loopdev(dev):
    subprocess.run(["losetup", "-d", dev])
    os.unlink(LOOP_IMG)


def start_workload(argv, env=None):
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, env=env)
    time.sleep(2)  # warm up
    return p


def stop_workload(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    p.wait()


def agg(runs, prog):
    c = sum(r[prog][0] for r in runs if prog in r)
    t = sum(r[prog][1] for r in runs if prog in r)
    return c, t


def bench_tool(tool, seconds, reps, base_only):
    progs, wl, opts = TOOLS[tool]
    os.makedirs(BUILD, exist_ok=True)
    objs = {"orig": os.path.join(BUILD, f"{tool}.orig.o")}
    compile_obj(os.path.join(ORIG_DIR, f"{tool}.bpf.c"), objs["orig"])
    if not base_only:
        objs["opt"] = os.path.join(BUILD, f"{tool}.opt.o")
        compile_obj(os.path.join(OPT_DIR, f"{tool}.bpf.c"), objs["opt"])
    runs = {k: [] for k in objs}
    skips = {}
    loopdev = None
    env = None
    if "blockio" in wl and not os.environ.get("BENCH_NO_LOOP"):
        loopdev = setup_loopdev()
        env = dict(os.environ, BENCH_BLKDEV=loopdev)
    p = start_workload(wl, env)
    try:
        for _ in range(reps):
            for k in objs:
                res, sk = run_once(objs[k], seconds, progs, opts)
                runs[k].append(res)
                skips.update({f"{k}:{n}": v for n, v in sk.items()})
    finally:
        stop_workload(p)
        if loopdev:
            teardown_loopdev(loopdev)

    out = {"tool": tool, "programs": {}, "skips": skips}
    for k in objs:  # emitted perf/ringbuf records (sanity: should track event counts)
        out[f"{k}_records"] = sum(r.get("__out", (0, 0))[0] for r in runs[k])
        out[f"{k}_lost"] = sum(r.get("__out", (0, 0))[1] for r in runs[k])
    num = den = 0.0
    per_rep = {k: [] for k in objs}
    for prog in progs:
        c0, t0 = agg(runs["orig"], prog)
        if not c0:
            continue
        e = {"orig_cnt": c0, "orig_ns": t0 / c0}
        if not base_only:
            c1, t1 = agg(runs["opt"], prog)
            if not c1:
                continue
            e.update(opt_cnt=c1, opt_ns=t1 / c1, speedup=(t0 / c0) / (t1 / c1))
            num += c0 * e["orig_ns"]
            den += c0 * e["opt_ns"]
        out["programs"][prog] = e
    if not base_only and den:
        out["speedup"] = num / den
        # per-rep tool-level ns/event (original's event mix) for a spread estimate
        w = {p: out["programs"][p]["orig_cnt"] for p in out["programs"]}
        wsum = sum(w.values())
        for k in objs:
            for r in runs[k]:
                if all(p in r and r[p][0] for p in w):
                    per_rep[k].append(sum(w[p] * r[p][1] / r[p][0] for p in w) / wsum)
        out["orig_ns_event"] = num / wsum
        out["opt_ns_event"] = den / wsum
        out["per_rep"] = per_rep
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seconds", type=int, default=5)
    ap.add_argument("--reps", type=int, default=4)
    ap.add_argument("--only")
    ap.add_argument("--base-only", action="store_true")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    tools = a.only.split(",") if a.only else list(TOOLS)
    if not a.base_only:
        tools = [t for t in tools if os.path.exists(os.path.join(OPT_DIR, f"{t}.bpf.c"))]
    os.makedirs(RESULTS, exist_ok=True)
    os.makedirs(BUILD, exist_ok=True)
    give_back(RESULTS)
    give_back(BUILD)
    allres = {}
    for t in tools:
        try:
            r = bench_tool(t, a.seconds, a.reps, a.base_only)
        except Exception as e:  # keep going
            r = {"tool": t, "error": str(e)}
        allres[t] = r
        if "error" in r:
            print(f"{t:12s} ERROR {r['error'][:300]}", flush=True)
        elif a.base_only:
            print(f"{t:12s} " + "  ".join(f"{p}={v['orig_ns']:.0f}ns({v['orig_cnt']})"
                                       for p, v in r["programs"].items())
                  + (f"  skips={r['skips']}" if r["skips"] else ""), flush=True)
        else:
            sp = r.get("speedup")
            print(f"{t:12s} orig={r.get('orig_ns_event', 0):8.1f}ns opt={r.get('opt_ns_event', 0):8.1f}ns "
                  f"speedup={sp if sp is None else round(sp, 3)}"
                  + (f"  records orig={r['orig_records']} opt={r['opt_records']} lost {r['orig_lost']}/{r['opt_lost']}"
                     if r.get("orig_records") or r.get("opt_records") else ""), flush=True)
    name = ("base" if a.base_only else "compare") + (f"_{a.tag}" if a.tag else "") + ".json"
    with open(os.path.join(RESULTS, name), "w") as f:
        json.dump(allres, f, indent=1)
    give_back(os.path.join(RESULTS, name))


if __name__ == "__main__":
    main()
