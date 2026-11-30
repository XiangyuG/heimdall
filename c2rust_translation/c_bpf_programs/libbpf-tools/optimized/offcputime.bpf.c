// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021 Wenbo Zhang
//
// Aggressively optimized offcputime. Program/map names unchanged.
//
//  [S3] start: HASH(pid) -> TASK_STORAGE keyed by prev / next (BTF task
//       pointers); consuming writes start_ts = 0 instead of a hash delete.
//       Idle tasks are distinct task_structs per CPU, so no cpu-id remap is
//       needed for the storage key (key.pid still gets the cpu id, as before).
//  [L1+L2] tp_btf: pid/tgid/flags/__state/comm are plain loads, each read
//       once (the original probe-read prev's pid/tgid/flags twice each).
//  [L6] info: lookup first and only insert (NOEXIST) on a miss, instead of
//       a NOEXIST update attempt (bucket lock + EEXIST) on every switch.
//       comm is copied with two 8-byte loads (NUL-padded in the kernel)
//       only when the key is new; the original left uninitialised stack
//       bytes after the NUL, the copy here is fully defined.
//  raw_tp fallback keeps the original algorithm.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define PF_KTHREAD		0x00200000	/* I am a kernel thread */
#define MAX_ENTRIES		10240
#define TASK_COMM_LEN		16
#define MAX_PID_NR		30
#define MAX_TID_NR		30

struct key_t {
	__u32 pid;
	__u32 tgid;
	int user_stack_id;
	int kern_stack_id;
};

struct val_t {
	__u64 delta;
	char comm[TASK_COMM_LEN];
};

const volatile bool kernel_threads_only = false;
const volatile bool user_threads_only = false;
const volatile __u64 max_block_us = -1;
const volatile __u64 min_block_us = 1;
const volatile bool filter_by_tgid = false;
const volatile bool filter_by_pid = false;
const volatile long state = -1;

struct internal_key {
	u64 start_ts;
	struct key_t key;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct internal_key);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, struct internal_key);
	__uint(max_entries, MAX_ENTRIES);
} start_raw SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(key_size, sizeof(u32));
} stackmap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct key_t);
	__type(value, struct val_t);
	__uint(max_entries, MAX_ENTRIES);
} info SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, u8);
	__uint(max_entries, MAX_PID_NR);
} tgids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, u32);
	__type(value, u8);
	__uint(max_entries, MAX_TID_NR);
} pids SEC(".maps");

static __always_inline bool allow(u32 tgid, u32 pid, u32 flags, long st)
{
	if (filter_by_tgid && !bpf_map_lookup_elem(&tgids, &tgid))
		return false;
	if (filter_by_pid && !bpf_map_lookup_elem(&pids, &pid))
		return false;
	if (user_threads_only && (flags & PF_KTHREAD))
		return false;
	else if (kernel_threads_only && !(flags & PF_KTHREAD))
		return false;
	if (state != -1 && st != state)
		return false;
	return true;
}

static __always_inline void fill_key(void *ctx, struct key_t *k, u32 pid, u32 tgid, u32 flags)
{
	k->pid = pid ? pid : bpf_get_smp_processor_id();
	k->tgid = tgid;
	if (flags & PF_KTHREAD)
		k->user_stack_id = -1;
	else
		k->user_stack_id = bpf_get_stackid(ctx, &stackmap, BPF_F_USER_STACK);
	k->kern_stack_id = bpf_get_stackid(ctx, &stackmap, 0);
}

static __always_inline void account(struct internal_key *ik)
{
	struct val_t *valp;
	s64 delta = (s64)(bpf_ktime_get_ns() - ik->start_ts);

	if (delta < 0)
		return;
	delta /= 1000U;
	if (delta < min_block_us || delta > max_block_us)
		return;
	valp = bpf_map_lookup_elem(&info, &ik->key);
	if (valp)
		__sync_fetch_and_add(&valp->delta, delta);
}

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	struct internal_key *ik;
	u32 pid = prev->pid, tgid = prev->tgid, flags = prev->flags;

	if (allow(tgid, pid, flags, state != -1 ? task_state_btf(prev) : 0)) {
		ik = bpf_task_storage_get(&start, prev, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (ik) {
			ik->start_ts = bpf_ktime_get_ns();
			fill_key(ctx, &ik->key, pid, tgid, flags);
			if (!bpf_map_lookup_elem(&info, &ik->key)) {
				struct val_t val = { .delta = 0 };

				__builtin_memcpy(val.comm, prev->comm, TASK_COMM_LEN);
				bpf_map_update_elem(&info, &ik->key, &val, BPF_NOEXIST);
			}
		}
	}

	ik = bpf_task_storage_get(&start, next, 0, 0);
	if (!ik || !ik->start_ts)
		return 0;
	account(ik);
	ik->start_ts = 0;
	return 0;
}

SEC("raw_tp/sched_switch")
int BPF_PROG(sched_switch_raw, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	struct internal_key *ikp, ik;
	u32 pid = BPF_CORE_READ(prev, pid), tgid = BPF_CORE_READ(prev, tgid);
	u32 flags = BPF_CORE_READ(prev, flags);

	if (allow(tgid, pid, flags, state != -1 ? get_task_state(prev) : 0)) {
		struct val_t val = { .delta = 0 };

		ik.start_ts = bpf_ktime_get_ns();
		fill_key(ctx, &ik.key, pid, tgid, flags);
		pid = ik.key.pid;
		bpf_map_update_elem(&start_raw, &pid, &ik, 0);
		bpf_probe_read_kernel_str(&val.comm, sizeof(val.comm), prev->comm);
		bpf_map_update_elem(&info, &ik.key, &val, BPF_NOEXIST);
	}
	pid = BPF_CORE_READ(next, pid);
	ikp = bpf_map_lookup_elem(&start_raw, &pid);
	if (!ikp)
		return 0;
	account(ikp);
	bpf_map_delete_elem(&start_raw, &pid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
