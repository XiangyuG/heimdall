// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2022 Nicolas Sterchele
//
// Aggressively optimized wakeuptime. Program/map names unchanged.
//
//  [S3] start: HASH(tid) -> TASK_STORAGE keyed by prev / p (BTF pointers);
//       the wakeup consumes the stamp by writing 0 (the original deleted it
//       and then read the freed element).
//  [L1] p->comm is copied with plain 16-byte loads (kernel NUL-pads comm)
//       instead of bpf_probe_read_kernel.
//  [L4] targ_pid check on the switch path uses prev->tgid (a load) rather
//       than a helper; the delta window is checked before the stack walk.
//  [L6] counts: lookup first, NOEXIST insert of the final value on a miss
//       (no zero insert + second lookup + atomic).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define PF_KTHREAD		0x00200000	/* kernel thread */
#define TASK_COMM_LEN		16
#define MAX_ENTRIES		10240

struct key_t {
	char waker[TASK_COMM_LEN];
	char target[TASK_COMM_LEN];
	int w_k_stack_id;
};

const volatile pid_t targ_pid = 0;
const volatile __u64 max_block_ns = -1;
const volatile __u64 min_block_ns = 1;
const volatile bool user_threads_only = false;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct key_t);
	__type(value, u64);
} counts SEC(".maps");

DEFINE_TASK_TS_MAP(start);

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(key_size, sizeof(u32));
} stackmap SEC(".maps");

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	u64 *tsp;

	if (targ_pid && targ_pid != prev->tgid)
		return 0;
	if (user_threads_only && prev->flags & PF_KTHREAD)
		return 0;
	tsp = bpf_task_storage_get(&start, prev, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (tsp)
		*tsp = bpf_ktime_get_ns();
	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(sched_wakeup, struct task_struct *p)
{
	struct key_t key;
	u64 delta, *tsp, *cnt;

	if (targ_pid && targ_pid != p->tgid)
		return 0;
	tsp = bpf_task_storage_get(&start, p, 0, 0);
	if (!tsp || !*tsp)
		return 0;
	delta = bpf_ktime_get_ns() - *tsp;
	*tsp = 0;
	if ((delta < min_block_ns) || (delta > max_block_ns))
		return 0;

	__builtin_memset(&key, 0, sizeof(key));	/* 4 bytes of tail padding */
	key.w_k_stack_id = bpf_get_stackid(ctx, &stackmap, 0);
	__builtin_memcpy(key.target, p->comm, TASK_COMM_LEN);
	bpf_get_current_comm(&key.waker, sizeof(key.waker));
	cnt = bpf_map_lookup_elem(&counts, &key);
	if (cnt) {
		__atomic_add_fetch(cnt, delta, __ATOMIC_RELAXED);
		return 0;
	}
	if (!bpf_map_update_elem(&counts, &key, &delta, BPF_NOEXIST))
		return 0;
	cnt = bpf_map_lookup_elem(&counts, &key);
	if (cnt)
		__atomic_add_fetch(cnt, delta, __ATOMIC_RELAXED);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
