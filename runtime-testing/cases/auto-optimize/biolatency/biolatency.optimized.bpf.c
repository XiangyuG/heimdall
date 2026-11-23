// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

/* Inlined runtime-testing/include/bits.bpf.h for an independent case. */
/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __BITS_BPF_H
#define __BITS_BPF_H

#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, val) ((*(volatile typeof(x) *)&(x)) = val)

static __always_inline u64 log2(u32 v)
{
    unsigned long long __ebpf_log_v = v;
    unsigned long long __ebpf_log_s = (((__ebpf_log_v >> 32) + 0xffffffffULL) >> 32) << 5;
    unsigned long long __ebpf_log_r = __ebpf_log_s;
    __ebpf_log_v >>= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffff0000ULL) >> 32) << 4;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffffff00ULL) >> 32) << 3;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffff0ULL) >> 32) << 2;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffffcULL) >> 32) << 1;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    return __ebpf_log_r | (__ebpf_log_v >> 1);
}

static __always_inline u64 log2l(u64 v)
{
    unsigned long long __ebpf_log_v = v;
    unsigned long long __ebpf_log_s = (((__ebpf_log_v >> 32) + 0xffffffffULL) >> 32) << 5;
    unsigned long long __ebpf_log_r = __ebpf_log_s;
    __ebpf_log_v >>= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffff0000ULL) >> 32) << 4;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffffff00ULL) >> 32) << 3;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffff0ULL) >> 32) << 2;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffffcULL) >> 32) << 1;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    return __ebpf_log_r | (__ebpf_log_v >> 1);
}

#endif /* __BITS_BPF_H */

#include "core_fixes.bpf.h"

#define MAX_ENTRIES	10240
#define DISK_NAME_LEN	32
#define MAX_SLOTS	27

#define MINORBITS	20
#define MINORMASK	((1U << MINORBITS) - 1)

#define MKDEV(ma, mi)	(((ma) << MINORBITS) | (mi))

struct hist_key {
	__u32 cmd_flags;
	__u32 dev;
};

struct hist {
	__u32 slots[MAX_SLOTS];
};


extern int LINUX_KERNEL_VERSION __kconfig;

const volatile bool filter_cg = false;
const volatile bool targ_per_disk = false;
const volatile bool targ_per_flag = false;
const volatile bool targ_queued = false;
const volatile bool targ_ms = false;
const volatile bool filter_dev = false;
const volatile __u32 targ_dev = 0;
const volatile bool targ_single = true;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct request *);
	__type(value, u64);
} start SEC(".maps");

static struct hist initial_hist;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct hist_key);
	__type(value, struct hist);
} hists SEC(".maps");

static int __always_inline trace_rq_start(struct request *rq, int issue)
{
	u64 ts;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;

	if (issue && targ_queued && BPF_CORE_READ(rq, q, elevator))
		return 0;

	ts = bpf_ktime_get_ns();

	if (filter_dev) {
		struct gendisk *disk = get_disk(rq);
		u32 dev;

		dev = disk ? MKDEV(BPF_CORE_READ(disk, major),
				BPF_CORE_READ(disk, first_minor)) : 0;
		if (targ_dev != dev)
			return 0;
	}
	bpf_map_update_elem(&start, &rq, &ts, 0);
	return 0;
}

static int handle_block_rq_insert(__u64 *ctx)
{
	/**
	 * commit a54895fa (v5.11-rc1) changed tracepoint argument list
	 * from TP_PROTO(struct request_queue *q, struct request *rq)
	 * to TP_PROTO(struct request *rq)
	 */
	if (!targ_single)
		return trace_rq_start((void *)ctx[1], false);
	else
		return trace_rq_start((void *)ctx[0], false);
}

static int handle_block_rq_issue(__u64 *ctx)
{
	/**
	 * commit a54895fa (v5.11-rc1) changed tracepoint argument list
	 * from TP_PROTO(struct request_queue *q, struct request *rq)
	 * to TP_PROTO(struct request *rq)
	 */
	if (!targ_single)
		return trace_rq_start((void *)ctx[1], true);
	else
		return trace_rq_start((void *)ctx[0], true);
}

static int handle_block_rq_complete(struct request *rq, int error, unsigned int nr_bytes)
{
	u64 slot, *tsp, ts = bpf_ktime_get_ns();
	struct hist_key hkey = {};
	struct hist *histp;
	s64 delta;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;

	tsp = bpf_map_lookup_elem(&start, &rq);
	if (!tsp)
		return 0;

	delta = (s64)(ts - *tsp);
	if (({ unsigned long long __ebpf_opt_1_0 = ((unsigned long long)((long long)(delta))) ^ 0x8000000000000000ULL; unsigned long long __ebpf_opt_1_1 = ((unsigned long long)((long long)(0))) ^ 0x8000000000000000ULL; (int)((((~__ebpf_opt_1_0 & __ebpf_opt_1_1) | (~(__ebpf_opt_1_0 ^ __ebpf_opt_1_1) & (__ebpf_opt_1_0 - __ebpf_opt_1_1))) >> 63)); }))
		goto cleanup;

	if (targ_per_disk) {
		struct gendisk *disk = get_disk(rq);

		hkey.dev = disk ? MKDEV(BPF_CORE_READ(disk, major),
					BPF_CORE_READ(disk, first_minor)) : 0;
	}
	if (targ_per_flag)
		hkey.cmd_flags = BPF_CORE_READ(rq, cmd_flags);

	histp = bpf_map_lookup_elem(&hists, &hkey);
	if (!histp) {
		bpf_map_update_elem(&hists, &hkey, &initial_hist, 0);
		histp = bpf_map_lookup_elem(&hists, &hkey);
		if (!histp)
			goto cleanup;
	}

	if (targ_ms)
		delta /= 1000000U;
	else
		delta /= 1000U;
	slot = log2l(delta);
	slot = ({ unsigned long long __ebpf_opt_4_0 = (({ unsigned long long __ebpf_opt_3_0 = (unsigned long long)(({ unsigned long long __ebpf_opt_2_0 = ((unsigned long long)((unsigned long long)(slot))); unsigned long long __ebpf_opt_2_1 = ((unsigned long long)((unsigned long long)(MAX_SLOTS))); (int)((((~__ebpf_opt_2_0 & __ebpf_opt_2_1) | (~(__ebpf_opt_2_0 ^ __ebpf_opt_2_1) & (__ebpf_opt_2_0 - __ebpf_opt_2_1))) >> 63) ^ 1ULL); })); (int)((__ebpf_opt_3_0 | (0ULL - __ebpf_opt_3_0)) >> 63); })); unsigned long long __ebpf_opt_4_1 = (MAX_SLOTS - 1); unsigned long long __ebpf_opt_4_2 = (slot); unsigned long long __ebpf_opt_4_3 = 0ULL - __ebpf_opt_4_0; (unsigned long long)(__ebpf_opt_4_2 ^ ((__ebpf_opt_4_1 ^ __ebpf_opt_4_2) & __ebpf_opt_4_3)); });
	__sync_fetch_and_add(&histp->slots[slot], 1);

cleanup:
	bpf_map_delete_elem(&start, &rq);
	return 0;
}

SEC("tp_btf/block_rq_insert")
int block_rq_insert_btf(u64 *ctx)
{
	return handle_block_rq_insert(ctx);
}

SEC("tp_btf/block_rq_issue")
int block_rq_issue_btf(u64 *ctx)
{
	return handle_block_rq_issue(ctx);
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(block_rq_complete_btf, struct request *rq, int error, unsigned int nr_bytes)
{
	return handle_block_rq_complete(rq, error, nr_bytes);
}

SEC("raw_tp/block_rq_insert")
int BPF_PROG(block_rq_insert)
{
	return handle_block_rq_insert(ctx);
}

SEC("raw_tp/block_rq_issue")
int BPF_PROG(block_rq_issue)
{
	return handle_block_rq_issue(ctx);
}

SEC("raw_tp/block_rq_complete")
int BPF_PROG(block_rq_complete, struct request *rq, int error, unsigned int nr_bytes)
{
	return handle_block_rq_complete(rq, error, nr_bytes);
}

char LICENSE[] SEC("license") = "GPL";
