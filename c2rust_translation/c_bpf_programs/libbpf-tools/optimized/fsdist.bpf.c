/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2021 Hengqi Chen */
/*
 * Aggressively optimized fsdist. Program names unchanged.
 *
 *  [S3] starts: HASH(tid) -> TASK_STORAGE (one storage lookup per probe,
 *       no update/lookup/delete triple). Needs kernel >= 5.11.
 *  [S1] hists sharded per CPU: hists[cpu][op], plain increments; userspace
 *       sums over CPUs.
 *  [L7] probe_return is always inlined so `op` is a constant per program
 *       and the op >= F_MAX_OP check folds away.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

const volatile pid_t target_pid = 0;
const volatile bool in_ms = false;

enum fs_file_op {
	F_READ,
	F_WRITE,
	F_OPEN,
	F_FSYNC,
	F_GETATTR,
	F_MAX_OP,
};

#define MAX_SLOTS	32

struct hist {
	__u32 slots[MAX_SLOTS];
};

DEFINE_TASK_TS_MAP(starts);

struct hist hists[NR_SHARDS][F_MAX_OP] __attribute__((aligned(64))) = {};

static __always_inline int probe_entry(void)
{
	__u64 *tsp;

	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	tsp = task_ts_get(&starts, true);
	if (tsp)
		*tsp = bpf_ktime_get_ns();
	return 0;
}

static __always_inline int probe_return(enum fs_file_op op)
{
	__u64 ts = bpf_ktime_get_ns();
	__u64 *tsp, slot;
	__s64 delta;
	__u64 cpu;

	tsp = task_ts_get(&starts, false);
	if (!tsp || !*tsp)
		return 0;
	delta = (__s64)(ts - *tsp);
	*tsp = 0;
	if (delta < 0)
		return 0;
	delta = in_ms ? delta / 1000000 : delta / 1000;
	slot = log2_u64(delta);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	cpu = shard_id();
	SHARD_ADD(cpu, hists[cpu][op].slots[slot], 1);
	return 0;
}

#define FS_PROBES(kname, fname, OP)					\
SEC("kprobe/dummy_" #fname) int BPF_KPROBE(kname##_entry) { return probe_entry(); } \
SEC("kretprobe/dummy_" #fname) int BPF_KRETPROBE(kname##_exit) { return probe_return(OP); } \
SEC("fentry/dummy_" #fname) int BPF_PROG(kname##_fentry) { return probe_entry(); } \
SEC("fexit/dummy_" #fname) int BPF_PROG(kname##_fexit) { return probe_return(OP); }

FS_PROBES(file_read, file_read, F_READ)
FS_PROBES(file_write, file_write, F_WRITE)
FS_PROBES(file_open, file_open, F_OPEN)
FS_PROBES(file_sync, file_sync, F_FSYNC)
FS_PROBES(getattr, getattr, F_GETATTR)

char LICENSE[] SEC("license") = "Dual BSD/GPL";
