// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2023 Wenbo Zhang */
/*
 * Aggressively optimized futexctn. Program/map names unchanged.
 *
 *  [S3] start: HASH(pid_tgid) -> TASK_STORAGE of the current task (one
 *       storage access at enter and at exit instead of update / lookup /
 *       delete). A consumed entry is marked ts = 0. Kernel >= 5.11.
 *  [T0] default (per-thread) mode: the hist key contains the thread's own
 *       pid_tgid, so exactly one thread -- running on one CPU at a time --
 *       ever writes a given value. The 3 atomic adds, 2 atomic reads and
 *       2 CAS of the original become plain loads/stores. Summary mode (key
 *       = tgid, shared by a process's threads) keeps the atomics.
 *  [C3] comm is recorded when the key is first inserted instead of being
 *       re-copied on every contended wait (stale only if the thread renames
 *       itself afterwards).
 *  [L6] miss path: one NOEXIST insert of a value holding the first sample.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "opt_common.bpf.h"

#define MAX_ENTRIES	10240
#define TASK_COMM_LEN	16
#define MAX_SLOTS	36

struct hist_key {
	__u64 pid_tgid;
	__u64 uaddr;
	int user_stack_id;
};

struct hist {
	__u32 slots[MAX_SLOTS];
	char comm[TASK_COMM_LEN];
	__u64 contended;
	__u64 total_elapsed;
	__u64 min;
	__u64 max;
};

#define FUTEX_WAIT		0
#define FUTEX_PRIVATE_FLAG	128
#define FUTEX_CLOCK_REALTIME	256
#define FUTEX_CMD_MASK		~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME)

const volatile bool targ_summary = false;
const volatile bool targ_ms = false;
const volatile __u64 targ_lock = 0;
const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tid = 0;

struct val_t {
	u64 ts;
	u64 uaddr;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct val_t);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(key_size, sizeof(u32));
} stackmap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct hist_key);
	__type(value, struct hist);
} hists SEC(".maps");


SEC("tracepoint/syscalls/sys_enter_futex")
int futex_enter(struct syscall_trace_enter *ctx)
{
	struct val_t *v;
	u64 pid_tgid, uaddr;
	u32 tid;

	if (((int)ctx->args[1] & FUTEX_CMD_MASK) != FUTEX_WAIT)
		return 0;
	pid_tgid = bpf_get_current_pid_tgid();
	tid = (__u32)pid_tgid;
	if (targ_pid && targ_pid != pid_tgid >> 32)
		return 0;
	if (targ_tid && targ_tid != tid)
		return 0;
	uaddr = ctx->args[0];
	if (targ_lock && targ_lock != uaddr)
		return 0;
	v = bpf_task_storage_get(&start, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!v)
		return 0;
	v->uaddr = uaddr;
	v->ts = bpf_ktime_get_ns();
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_futex")
int futex_exit(struct syscall_trace_exit *ctx)
{
	u64 pid_tgid, slot, ts;
	struct hist_key hkey = {};
	struct hist *histp;
	struct val_t *vp;
	s64 delta;

	ts = bpf_ktime_get_ns();
	vp = bpf_task_storage_get(&start, bpf_get_current_task_btf(), 0, 0);
	if (!vp || !vp->ts)
		return 0;
	delta = (s64)(ts - vp->ts);
	vp->ts = 0;
	if ((int)ctx->ret < 0 || delta < 0)
		return 0;

	pid_tgid = bpf_get_current_pid_tgid();
	hkey.pid_tgid = pid_tgid;
	hkey.uaddr = vp->uaddr;
	if (!targ_summary)
		hkey.user_stack_id = bpf_get_stackid(ctx, &stackmap, BPF_F_USER_STACK);
	else
		hkey.pid_tgid >>= 32;

	if (targ_ms)
		delta /= 1000000U;
	else
		delta /= 1000U;
	slot = log2_u64(delta);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;

	histp = bpf_map_lookup_elem(&hists, &hkey);
	if (!histp) {
		struct hist init = {};

		init.slots[slot] = 1;
		init.contended = 1;
		init.total_elapsed = delta;
		init.min = delta;
		init.max = delta;
		bpf_get_current_comm(&init.comm, sizeof(init.comm));
		if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
			return 0;
		histp = bpf_map_lookup_elem(&hists, &hkey);
		if (!histp)
			return 0;
	}
	if (!targ_summary) {
		/* single writer: this thread */
		histp->slots[slot]++;
		histp->contended++;
		histp->total_elapsed += delta;
		if (!histp->min || histp->min > delta)
			histp->min = delta;
		if (histp->max < delta)
			histp->max = delta;
	} else {
		u64 min, max;

		__sync_fetch_and_add(&histp->slots[slot], 1);
		__sync_fetch_and_add(&histp->contended, 1);
		__sync_fetch_and_add(&histp->total_elapsed, delta);
		min = __sync_fetch_and_add(&histp->min, 0);
		if (!min || min > delta)
			__sync_val_compare_and_swap(&histp->min, min, delta);
		max = __sync_fetch_and_add(&histp->max, 0);
		if (max < delta)
			__sync_val_compare_and_swap(&histp->max, max, delta);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";