// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized biosnoop. Program names and event layout unchanged.
//
//  [S2/T3] infobyreq and start (both keyed by the request pointer, both
//       deleted at completion) are merged into one map `start` whose value
//       carries the pid/comm and the stage timestamps plus two validity
//       flags. Completion: 1 lookup + 1 delete instead of 2 + 2; io_start /
//       insert / issue update the shared entry in place. (Both maps are
//       private to the BPF side; userspace never reads them.)
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF; the 64-byte event is written in
//       place (every field written). Userspace must use ring_buffer__new().
//  [L1] fentry/tp_btf: rq->q->elevator, __sector, __data_len, cmd_flags and
//       disk major/first_minor are plain loads (kprobe merge_bio is the only
//       program that still needs a probe read, and it reads nothing).
//  The original's bpf_get_current_comm(&comm, sizeof(&comm)) (8 bytes:
//  7 chars + NUL) is preserved so output is byte-identical.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define MAX_ENTRIES	10240
#define DISK_NAME_LEN	32
#define TASK_COMM_LEN	16
#define RWBS_LEN	8

struct event {
	char comm[TASK_COMM_LEN];
	__u64 delta;
	__u64 qdelta;
	__u64 ts;
	__u64 sector;
	__u32 len;
	__u32 pid;
	__u32 cmd_flags;
	__u32 dev;
};

const volatile bool filter_cg = false;
const volatile bool targ_queued = false;
const volatile bool filter_dev = false;
const volatile __u32 targ_dev = 0;
const volatile __u64 min_ns = 0;

extern __u32 LINUX_KERNEL_VERSION __kconfig;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct reqinfo {
	char comm[TASK_COMM_LEN];	/* piddata */
	u32 pid;
	u32 has_pid;
	u64 insert;			/* stage */
	u64 issue;
	u32 dev;
	u32 has_stage;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct request *);
	__type(value, struct reqinfo);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void fill_pid(struct reqinfo *ri)
{
	__u64 c = 0;

	ri->pid = bpf_get_current_pid_tgid() >> 32;
	bpf_get_current_comm(&c, sizeof(c));	/* sizeof(&comm) in the original */
	*(__u64 *)ri->comm = c;
	*(__u64 *)(ri->comm + 8) = 0;
	ri->has_pid = 1;
}

static __always_inline int trace_pid(struct request *rq)
{
	struct reqinfo *ri;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	ri = bpf_map_lookup_elem(&start, &rq);
	if (ri) {
		fill_pid(ri);
		return 0;
	}
	struct reqinfo init = {};

	fill_pid(&init);
	bpf_map_update_elem(&start, &rq, &init, 0);
	return 0;
}

SEC("fentry/blk_account_io_start")
int BPF_PROG(blk_account_io_start, struct request *rq)
{
	return trace_pid(rq);
}

SEC("tp_btf/block_io_start")
int BPF_PROG(block_io_start, struct request *rq)
{
	return trace_pid(rq);
}

SEC("kprobe/blk_account_io_merge_bio")
int BPF_KPROBE(blk_account_io_merge_bio, struct request *rq)
{
	return trace_pid(rq);
}

static __always_inline int trace_rq_start(struct request *rq, bool insert)
{
	u64 ts = bpf_ktime_get_ns();
	struct reqinfo *ri;
	u32 dev;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	ri = bpf_map_lookup_elem(&start, &rq);
	if (ri && ri->has_stage) {
		if (insert)
			ri->insert = ts;
		else
			ri->issue = ts;
		return 0;
	}
	dev = disk_dev_btf(get_disk_btf(rq));
	if (filter_dev && targ_dev != dev)
		return 0;
	if (ri) {	/* pid info present, first stage event */
		ri->insert = insert ? ts : 0;
		ri->issue = insert ? 0 : ts;
		ri->dev = dev;
		ri->has_stage = 1;
		return 0;
	}
	struct reqinfo init = {
		.insert = insert ? ts : 0,
		.issue = insert ? 0 : ts,
		.dev = dev,
		.has_stage = 1,
	};

	bpf_map_update_elem(&start, &rq, &init, 0);
	return 0;
}

#define RQ_ARG(ctx) ((struct request *)(LINUX_KERNEL_VERSION >= KERNEL_VERSION(5, 10, 137) ? \
					(ctx)[0] : (ctx)[1]))

SEC("tp_btf/block_rq_insert")
int BPF_PROG(block_rq_insert)
{
	return trace_rq_start(RQ_ARG(ctx), true);
}

SEC("tp_btf/block_rq_issue")
int BPF_PROG(block_rq_issue)
{
	return trace_rq_start(RQ_ARG(ctx), false);
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(block_rq_complete, struct request *rq, int error,
	     unsigned int nr_bytes)
{
	struct reqinfo *ri;
	struct event *e;
	u64 ts;
	s64 delta;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	ts = bpf_ktime_get_ns();
	ri = bpf_map_lookup_elem(&start, &rq);
	if (!ri || !ri->has_stage)
		return 0;	/* original: no stage -> return, infobyreq kept */
	delta = (s64)(ts - ri->issue);
	if (delta < 0 || delta < min_ns)
		goto cleanup;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		goto cleanup;
	if (ri->has_pid) {
		__builtin_memcpy(e->comm, ri->comm, TASK_COMM_LEN);
		e->pid = ri->pid;
	} else {
		__builtin_memset(e->comm, 0, TASK_COMM_LEN);
		e->comm[0] = '?';
		e->pid = 0;
	}
	e->delta = delta;
	e->qdelta = 0;
	if (targ_queued && rq->q->elevator)
		e->qdelta = ri->insert ? ri->issue - ri->insert : -1;
	e->ts = ts;
	e->sector = rq->__sector;
	e->len = rq->__data_len;
	e->cmd_flags = rq->cmd_flags;
	e->dev = ri->dev;
	bpf_ringbuf_submit(e, 0);
cleanup:
	bpf_map_delete_elem(&start, &rq);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
