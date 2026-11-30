// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2022 Francis Laniel <flaniel@linux.microsoft.com>
//
// Aggressively optimized biotop. Program/map names unchanged.
//
//  [X3+L1] blk_mq_start_request / blk_account_io_start / blk_account_io_done
//       are hooked with fentry instead of kprobe, so __data_len, cmd_flags
//       and disk major/first_minor are plain loads (original: 5 probe reads
//       per request). The __blk_account_io_* (older kernels) stay kprobes.
//  [S2/T3] start and whobyreq (both keyed by request, both deleted at done)
//       are merged into `start`: done does 1 lookup + 1 delete, not 2 + 2.
//       Both maps are BPF-private.
//  [S1] counts is a PERCPU_HASH: the done path adds to a CPU-local value
//       (the original's non-atomic += on a shared value also lost updates
//       under concurrency). Userspace sums bytes/us/io over CPUs.
//  [L6] counts miss path: one NOEXIST insert of the final value.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define REQ_OP_BITS 8
#define REQ_OP_MASK ((1 << REQ_OP_BITS) - 1)
#define TASK_COMM_LEN 16

struct info_t {
	__u32 pid;
	int rwflag;
	int major;
	int minor;
	char name[TASK_COMM_LEN];
};

struct val_t {
	__u64 bytes;
	__u64 us;
	__u32 io;
};

const volatile pid_t target_pid = 0;

struct reqstate {
	__u64 ts;		/* start_req_t */
	__u64 data_len;
	__u32 has_start;
	__u32 pid;		/* who_t */
	char name[TASK_COMM_LEN];
	__u32 has_who;
	__u32 pad;		/* keep the 48-byte value fully initialised */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, struct request *);
	__type(value, struct reqstate);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240);
	__type(key, struct info_t);
	__type(value, struct val_t);
} counts SEC(".maps");

static __always_inline int trace_start(struct request *req)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct reqstate *rs;

	if (target_pid && target_pid != pid)
		return 0;
	rs = bpf_map_lookup_elem(&start, &req);
	if (rs) {
		rs->pid = pid;
		bpf_get_current_comm(&rs->name, sizeof(rs->name));
		rs->has_who = 1;
		return 0;
	}
	struct reqstate init = { .pid = pid, .has_who = 1 };

	bpf_get_current_comm(&init.name, sizeof(init.name));
	bpf_map_update_elem(&start, &req, &init, 0);
	return 0;
}

static __always_inline void set_start(struct request *req, __u64 len)
{
	__u64 ts = bpf_ktime_get_ns();
	struct reqstate *rs = bpf_map_lookup_elem(&start, &req);

	if (rs) {
		rs->ts = ts;
		rs->data_len = len;
		rs->has_start = 1;
		return;
	}
	struct reqstate init = { .ts = ts, .data_len = len, .has_start = 1 };

	bpf_map_update_elem(&start, &req, &init, 0);
}

static __always_inline int trace_done(struct request *req, unsigned int cmd_flags,
				      int major, int minor)
{
	struct reqstate *rs;
	struct val_t *valp;
	u64 delta_us;

	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		goto cleanup;
	rs = bpf_map_lookup_elem(&start, &req);
	if (!rs || !rs->has_start)
		goto cleanup;
	delta_us = (bpf_ktime_get_ns() - rs->ts) / 1000;

	struct info_t info = {
		.major = major,
		.minor = minor,
		.rwflag = !!((cmd_flags & REQ_OP_MASK) == REQ_OP_WRITE),
	};

	if (rs->has_who) {
		info.pid = rs->pid;
		__builtin_memcpy(&info.name, rs->name, sizeof(info.name));
	}
	valp = bpf_map_lookup_elem(&counts, &info);
	if (valp) {
		valp->us += delta_us;
		valp->bytes += rs->data_len;
		valp->io++;
	} else {
		struct val_t v;

		__builtin_memset(&v, 0, sizeof(v));	/* 4 bytes of tail padding */
		v.bytes = rs->data_len;
		v.us = delta_us;
		v.io = 1;

		if (bpf_map_update_elem(&counts, &info, &v, BPF_NOEXIST)) {
			valp = bpf_map_lookup_elem(&counts, &info);
			if (valp) {
				valp->us += delta_us;
				valp->bytes += rs->data_len;
				valp->io++;
			}
		}
	}
cleanup:
	bpf_map_delete_elem(&start, &req);
	return 0;
}

static __always_inline int done_btf(struct request *req)
{
	struct gendisk *disk = get_disk_btf(req);

	return trace_done(req, req->cmd_flags, disk->major, disk->first_minor);
}

static __always_inline int done_core(struct request *req)
{
	struct gendisk *disk = get_disk(req);

	return trace_done(req, BPF_CORE_READ(req, cmd_flags),
			  BPF_CORE_READ(disk, major), BPF_CORE_READ(disk, first_minor));
}

SEC("fentry/blk_mq_start_request")
int BPF_PROG(blk_mq_start_request, struct request *req)
{
	set_start(req, req->__data_len);
	return 0;
}

SEC("fentry/blk_account_io_start")
int BPF_PROG(blk_account_io_start, struct request *req)
{
	return trace_start(req);
}

SEC("fentry/blk_account_io_done")
int BPF_PROG(blk_account_io_done, struct request *req)
{
	return done_btf(req);
}

SEC("kprobe/__blk_account_io_start")
int BPF_KPROBE(__blk_account_io_start, struct request *req)
{
	return trace_start(req);
}

SEC("kprobe/__blk_account_io_done")
int BPF_KPROBE(__blk_account_io_done, struct request *req)
{
	return done_core(req);
}

SEC("tp_btf/block_io_start")
int BPF_PROG(block_io_start, struct request *req)
{
	return trace_start(req);
}

SEC("tp_btf/block_io_done")
int BPF_PROG(block_io_done, struct request *req)
{
	return done_btf(req);
}

char LICENSE[] SEC("license") = "GPL";
