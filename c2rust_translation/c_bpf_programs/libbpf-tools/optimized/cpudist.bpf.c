// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized cpudist. Program/map names unchanged.
//
//  [L4] the cgroup filter runs before anything is read (the original did 4
//       probe reads + ktime first).
//  [L1] tp_btf: tgid/pid/__state/comm are plain loads.
//  [S3] start: HASH(pid) -> TASK_STORAGE keyed by prev/next; the stamp is
//       consumed implicitly (overwritten on the next switch), exactly like
//       the original, which never deleted it either.
//  [C1+S2+S1] default mode (key = -1) goes to a per-CPU sharded .bss
//       histogram hist_all[cpu] with plain adds; userspace sums over CPUs.
//       Per-process/per-thread modes still use `hists` (one NOEXIST insert
//       of a fully built value on a miss).
//  raw_tp fallback keeps HASH-based bookkeeping.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define TASK_RUNNING	0
#define TASK_COMM_LEN	16
#define MAX_SLOTS	36
#define ROW		48	/* 36 slots padded to 192 bytes */

struct hist {
	__u32 slots[MAX_SLOTS];
	char comm[TASK_COMM_LEN];
};

const volatile bool filter_cg = false;
const volatile bool targ_per_process = false;
const volatile bool targ_per_thread = false;
const volatile bool targ_offcpu = false;
const volatile bool targ_ms = false;
const volatile pid_t targ_tgid = -1;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

DEFINE_TASK_TS_MAP(start);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, u64);
} start_raw SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, struct hist);
} hists SEC(".maps");

__u32 hist_all[NR_SHARDS][ROW] __attribute__((aligned(64))) = {};

static __always_inline void add_sample(struct task_struct *task, u32 tgid, u32 pid,
				       u64 delta, const bool btf)
{
	struct hist *histp;
	u64 slot;
	u32 id;

	if (targ_ms)
		delta /= 1000000;
	else
		delta /= 1000;
	slot = log2_u64(delta);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	if (!targ_per_process && !targ_per_thread) {
		u64 cpu = shard_id();

		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
		return;
	}
	id = targ_per_process ? tgid : pid;
	histp = bpf_map_lookup_elem(&hists, &id);
	if (!histp) {
		struct hist init = {};

		init.slots[slot] = 1;
		if (btf)
			__builtin_memcpy(init.comm, task->comm, TASK_COMM_LEN);
		else
			BPF_CORE_READ_STR_INTO(&init.comm, task, comm);
		if (!bpf_map_update_elem(&hists, &id, &init, BPF_NOEXIST))
			return;
		histp = bpf_map_lookup_elem(&hists, &id);
		if (!histp)
			return;
	}
	__sync_fetch_and_add(&histp->slots[slot], 1);
}

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch_btf, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	struct task_struct *in = targ_offcpu ? next : prev;	/* sampled task */
	struct task_struct *out = targ_offcpu ? prev : next;	/* stamped task */
	u64 ts, *tsp;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	ts = bpf_ktime_get_ns();

	if (targ_offcpu || task_state_btf(prev) == TASK_RUNNING) {
		if (targ_tgid == -1 || targ_tgid == in->tgid) {
			tsp = bpf_task_storage_get(&start, in, 0, 0);
			if (tsp && *tsp && ts >= *tsp)
				add_sample(in, in->tgid, in->pid, ts - *tsp, true);
		}
	}
	if (targ_tgid == -1 || targ_tgid == out->tgid) {
		tsp = bpf_task_storage_get(&start, out, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (tsp)
			*tsp = ts;
	}
	return 0;
}

SEC("raw_tp/sched_switch")
int BPF_PROG(sched_switch_tp, bool preempt, struct task_struct *prev,
	     struct task_struct *next)
{
	u32 prev_tgid = BPF_CORE_READ(prev, tgid), prev_pid = BPF_CORE_READ(prev, pid);
	u32 tgid = BPF_CORE_READ(next, tgid), pid = BPF_CORE_READ(next, pid);
	u64 ts = bpf_ktime_get_ns(), *tsp;
	struct task_struct *it = targ_offcpu ? next : prev;
	u32 it_tgid = targ_offcpu ? tgid : prev_tgid, it_pid = targ_offcpu ? pid : prev_pid;
	u32 st_tgid = targ_offcpu ? prev_tgid : tgid, st_pid = targ_offcpu ? prev_pid : pid;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (targ_offcpu) {
		if (targ_tgid == -1 || targ_tgid == st_tgid)
			bpf_map_update_elem(&start_raw, &st_pid, &ts, 0);
	}
	if (targ_offcpu || get_task_state(prev) == TASK_RUNNING) {
		if (targ_tgid == -1 || targ_tgid == it_tgid) {
			tsp = bpf_map_lookup_elem(&start_raw, &it_pid);
			if (tsp && ts >= *tsp)
				add_sample(it, it_tgid, it_pid, ts - *tsp, false);
		}
	}
	if (!targ_offcpu && (targ_tgid == -1 || targ_tgid == st_tgid))
		bpf_map_update_elem(&start_raw, &st_pid, &ts, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
