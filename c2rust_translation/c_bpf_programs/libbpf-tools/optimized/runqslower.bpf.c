// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2019 Facebook
//
// Aggressively optimized runqslower. Program names and event layout unchanged.
//
//  [S3] start: HASH(pid) -> TASK_STORAGE keyed by the tracepoint's BTF task
//       pointers; consuming a stamp writes 0 instead of a hash delete.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF; the 48-byte event is written
//       in place (every field is written, so no zeroing). Userspace must use
//       ring_buffer__new(). Kernel >= 5.8.
//  [L1] tp_btf: pid/tgid/__state are plain loads and the two comms are
//       copied with 16-byte plain loads (task->comm is NUL-padded by the
//       kernel, so this equals the original's str read into a zeroed event).
//  [L2] prev->pid is loaded once.
//  [L5] no 48-byte stack event / 16-byte comm buffer zeroed per switch.
//  raw_tp fallbacks keep the original HASH + CO-RE reads.
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define TASK_RUNNING	0
#define TASK_COMM_LEN 16

struct event {
	char task[TASK_COMM_LEN];
	char prev_task[TASK_COMM_LEN];
	__u64 delta_us;
	pid_t pid;
	pid_t prev_pid;
};

const volatile char targ_comm[TASK_COMM_LEN] = {};
const volatile bool filter_comm = false;
const volatile __u64 min_us = 0;
const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tgid = 0;

DEFINE_TASK_TS_MAP(start);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u32);
	__type(value, u64);
} start_raw SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool comm_allowed(const char *comm)
{
	int i;

	for (i = 0; i < TASK_COMM_LEN && targ_comm[i] != '\0'; i++) {
		if (comm[i] != targ_comm[i])
			return false;
	}
	return true;
}

static __always_inline bool enqueue_allowed(u32 tgid, u32 pid, const char *comm)
{
	if (!pid)
		return false;
	if (targ_tgid && targ_tgid != tgid)
		return false;
	if (targ_pid && targ_pid != pid)
		return false;
	if (filter_comm && !comm_allowed(comm))
		return false;
	return true;
}

static __always_inline void enqueue_btf(struct task_struct *p)
{
	char comm[TASK_COMM_LEN];
	u64 *tsp;

	if (filter_comm)
		__builtin_memcpy(comm, p->comm, TASK_COMM_LEN);
	if (!enqueue_allowed(p->tgid, p->pid, comm))
		return;
	tsp = bpf_task_storage_get(&start, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (tsp)
		*tsp = bpf_ktime_get_ns();
}

static __always_inline int emit(u64 delta_us, struct task_struct *prev,
				struct task_struct *next, u32 pid, u32 prev_pid,
				const bool btf)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return 0;
	e->pid = pid;
	e->prev_pid = prev_pid;
	e->delta_us = delta_us;
	if (btf) {
		__builtin_memcpy(e->task, next->comm, TASK_COMM_LEN);
		__builtin_memcpy(e->prev_task, prev->comm, TASK_COMM_LEN);
	} else {
		__builtin_memset(e->task, 0, 2 * TASK_COMM_LEN);
		bpf_probe_read_kernel_str(e->task, sizeof(e->task), next->comm);
		bpf_probe_read_kernel_str(e->prev_task, sizeof(e->prev_task), prev->comm);
	}
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(sched_wakeup, struct task_struct *p)
{
	enqueue_btf(p);
	return 0;
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(sched_wakeup_new, struct task_struct *p)
{
	enqueue_btf(p);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	u64 *tsp, delta_us;

	if (task_state_btf(prev) == TASK_RUNNING)
		enqueue_btf(prev);

	tsp = bpf_task_storage_get(&start, next, 0, 0);
	if (!tsp || !*tsp)
		return 0;
	delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	if (min_us && delta_us <= min_us)
		return 0;	/* original keeps the stamp in this case too */
	*tsp = 0;
	return emit(delta_us, prev, next, next->pid, prev->pid, true);
}

/* ---- raw_tp fallbacks (no BTF task pointers) ---- */
static __always_inline int enqueue_raw(struct task_struct *p)
{
	char comm[TASK_COMM_LEN] = {};
	u32 pid = BPF_CORE_READ(p, pid);
	u64 ts;

	if (filter_comm)
		BPF_CORE_READ_STR_INTO(&comm, p, comm);
	if (!enqueue_allowed(BPF_CORE_READ(p, tgid), pid, comm))
		return 0;
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start_raw, &pid, &ts, 0);
	return 0;
}

SEC("raw_tp/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *p)
{
	return enqueue_raw(p);
}

SEC("raw_tp/sched_wakeup_new")
int BPF_PROG(handle_sched_wakeup_new, struct task_struct *p)
{
	return enqueue_raw(p);
}

SEC("raw_tp/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	u64 *tsp, delta_us;
	u32 pid;

	if (get_task_state(prev) == TASK_RUNNING)
		enqueue_raw(prev);
	pid = BPF_CORE_READ(next, pid);
	tsp = bpf_map_lookup_elem(&start_raw, &pid);
	if (!tsp)
		return 0;
	delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
	if (min_us && delta_us <= min_us)
		return 0;
	emit(delta_us, prev, next, pid, BPF_CORE_READ(prev, pid), false);
	bpf_map_delete_elem(&start_raw, &pid);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
