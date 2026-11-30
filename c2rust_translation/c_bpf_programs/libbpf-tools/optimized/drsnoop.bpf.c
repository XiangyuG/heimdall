// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized drsnoop. Program names and event layout unchanged.
//
//  [S3] start: HASH(pid) -> TASK_STORAGE of the current task; the end
//       tracepoint consumes it by clearing ts. Kernel >= 5.11.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, built in place (zeroed first:
//       4 bytes of tail padding). Userspace must use ring_buffer__new().
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN	16

struct event {
	char task[TASK_COMM_LEN];
	__u64 delta_ns;
	__u64 nr_reclaimed;
	__u64 nr_free_pages;
	pid_t pid;
};

const volatile pid_t targ_pid = 0;
const volatile pid_t targ_tgid = 0;
const volatile __u64 vm_zone_stat_kaddr = 0;

struct piddata {
	u64 ts;
	u64 nr_free_pages;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct piddata);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool filtered(u64 id)
{
	if (targ_tgid && targ_tgid != (u32)(id >> 32))
		return true;
	if (targ_pid && targ_pid != (u32)id)
		return true;
	return false;
}

static __always_inline int handle_direct_reclaim_begin(void)
{
	u64 *vm_zone_stat_kaddrp = (u64 *)vm_zone_stat_kaddr;
	struct piddata *p;

	if (filtered(bpf_get_current_pid_tgid()))
		return 0;
	p = bpf_task_storage_get(&start, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!p)
		return 0;
	p->ts = bpf_ktime_get_ns();
	p->nr_free_pages = 0;
	if (vm_zone_stat_kaddrp)
		bpf_probe_read_kernel(&p->nr_free_pages, sizeof(*vm_zone_stat_kaddrp),
				      &vm_zone_stat_kaddrp[NR_FREE_PAGES]);
	return 0;
}

static __always_inline int handle_direct_reclaim_end(unsigned long nr_reclaimed)
{
	u64 id = bpf_get_current_pid_tgid();
	struct piddata *p;
	struct event *e;
	s64 delta_ns;

	if (filtered(id))
		return 0;
	p = bpf_task_storage_get(&start, bpf_get_current_task_btf(), 0, 0);
	if (!p || !p->ts)
		return 0;   /* missed entry */
	delta_ns = bpf_ktime_get_ns() - p->ts;
	p->ts = 0;
	if (delta_ns < 0)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->pid = (u32)id;
	e->nr_reclaimed = nr_reclaimed;
	e->delta_ns = delta_ns;
	e->nr_free_pages = p->nr_free_pages;
	bpf_get_current_comm(&e->task, TASK_COMM_LEN);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("tp_btf/mm_vmscan_direct_reclaim_begin")
int BPF_PROG(direct_reclaim_begin_btf)
{
	return handle_direct_reclaim_begin();
}

SEC("tp_btf/mm_vmscan_direct_reclaim_end")
int BPF_PROG(direct_reclaim_end_btf, unsigned long nr_reclaimed)
{
	return handle_direct_reclaim_end(nr_reclaimed);
}

SEC("raw_tp/mm_vmscan_direct_reclaim_begin")
int BPF_PROG(direct_reclaim_begin)
{
	return handle_direct_reclaim_begin();
}

SEC("raw_tp/mm_vmscan_direct_reclaim_end")
int BPF_PROG(direct_reclaim_end, unsigned long nr_reclaimed)
{
	return handle_direct_reclaim_end(nr_reclaimed);
}

char LICENSE[] SEC("license") = "GPL";
