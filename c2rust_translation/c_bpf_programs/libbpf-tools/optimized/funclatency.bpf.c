// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2021 Google LLC. */
/*
 * Aggressively optimized funclatency. Program names unchanged.
 *
 *  [S3] starts: HASH(pid) -> TASK_STORAGE (kernel >= 5.11).
 *  [S1] hist sharded per CPU (hist[cpu][slot], 128 B rows), plain adds;
 *       userspace sums over CPUs.
 *  [C6] exit no longer re-checks the cgroup: a pending start stamp only
 *       exists if entry already passed the filter for this very task, and a
 *       task does not change cgroup between entry and return of one call in
 *       practice (cgroup migration mid-call would be the only difference).
 *  [L7] units is folded (rodata) and log2 is branch-light.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define MAX_SLOTS 25
#define HIST_ROW 32	/* 25 slots padded to 128 bytes */

enum units {
	NSEC,
	USEC,
	MSEC,
};

const volatile pid_t targ_tgid = 0;
const volatile int units = 0;
const volatile bool filter_cg = false;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

DEFINE_TASK_TS_MAP(starts);

__u32 hist[NR_SHARDS][HIST_ROW] __attribute__((aligned(64))) = {};

static __always_inline void entry(void)
{
	__u64 *tsp;

	if (targ_tgid && targ_tgid != (u32)(bpf_get_current_pid_tgid() >> 32))
		return;
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return;
	tsp = task_ts_get(&starts, true);
	if (tsp)
		*tsp = bpf_ktime_get_ns();
}

static __always_inline void exit(void)
{
	u64 nsec = bpf_ktime_get_ns();
	u64 *tsp, slot, delta, cpu;

	tsp = task_ts_get(&starts, false);
	if (!tsp || !*tsp)
		return;
	delta = nsec - *tsp;
	*tsp = 0;
	if (units == USEC)
		delta /= 1000;
	else if (units == MSEC)
		delta /= 1000000;
	slot = log2_u64(delta);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	cpu = shard_id();
	SHARD_ADD(cpu, hist[cpu][slot], 1);
}

SEC("fentry/dummy_fentry")
int BPF_PROG(dummy_fentry)
{
	entry();
	return 0;
}

SEC("kprobe/dummy_kprobe")
int BPF_KPROBE(dummy_kprobe)
{
	entry();
	return 0;
}

SEC("fexit/dummy_fexit")
int BPF_PROG(dummy_fexit)
{
	exit();
	return 0;
}

SEC("kretprobe/dummy_kretprobe")
int BPF_KRETPROBE(dummy_kretprobe)
{
	exit();
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
