// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized biolatency. Program/map names unchanged.
//
//  [L1] tp_btf: rq->q->elevator, disk major/first_minor, rq->cmd_flags are
//       plain loads instead of bpf_probe_read_kernel() (raw_tp fallbacks
//       keep the CO-RE probe reads).
//  [L4] the clock is read after the queued/dev filters, not before.
//  [C1+S2+S1] default mode (no per-disk / per-flag key: the hist key is the
//       constant {0,0}) goes to a per-CPU sharded .bss histogram
//       hist_all[cpu] with plain adds; userspace sums over CPUs. Keyed modes
//       still use `hists` (NOEXIST insert of a value already holding the
//       first sample on a miss).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define MAX_ENTRIES	10240
#define DISK_NAME_LEN	32
#define MAX_SLOTS	27
#define ROW		32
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

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct hist_key);
	__type(value, struct hist);
} hists SEC(".maps");

__u32 hist_all[NR_SHARDS][ROW] __attribute__((aligned(64))) = {};

static __always_inline int trace_rq_start(struct request *rq, int issue, const bool btf)
{
	u64 ts;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (issue && targ_queued &&
	    (btf ? (void *)rq->q->elevator : (void *)BPF_CORE_READ(rq, q, elevator)))
		return 0;
	if (filter_dev) {
		u32 dev;

		if (btf) {
			dev = disk_dev_btf(get_disk_btf(rq));
		} else {
			struct gendisk *disk = get_disk(rq);

			dev = disk ? MKDEV(BPF_CORE_READ(disk, major),
					   BPF_CORE_READ(disk, first_minor)) : 0;
		}
		if (targ_dev != dev)
			return 0;
	}
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start, &rq, &ts, 0);
	return 0;
}

static __always_inline int handle_complete(struct request *rq, const bool btf)
{
	u64 slot, *tsp, ts = bpf_ktime_get_ns();
	struct hist *histp;
	s64 delta;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	tsp = bpf_map_lookup_elem(&start, &rq);
	if (!tsp)
		return 0;
	delta = (s64)(ts - *tsp);
	if (delta < 0)
		goto cleanup;
	if (targ_ms)
		delta /= 1000000U;
	else
		delta /= 1000U;
	slot = log2_u64(delta);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;

	if (!targ_per_disk && !targ_per_flag) {
		u64 cpu = shard_id();

		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
		goto cleanup;
	}

	struct hist_key hkey = {};

	if (targ_per_disk) {
		if (btf) {
			hkey.dev = disk_dev_btf(get_disk_btf(rq));
		} else {
			struct gendisk *disk = get_disk(rq);

			hkey.dev = disk ? MKDEV(BPF_CORE_READ(disk, major),
						BPF_CORE_READ(disk, first_minor)) : 0;
		}
	}
	if (targ_per_flag)
		hkey.cmd_flags = btf ? rq->cmd_flags : BPF_CORE_READ(rq, cmd_flags);
	histp = bpf_map_lookup_elem(&hists, &hkey);
	if (!histp) {
		struct hist init = {};

		init.slots[slot] = 1;
		if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
			goto cleanup;
		histp = bpf_map_lookup_elem(&hists, &hkey);
		if (!histp)
			goto cleanup;
	}
	__sync_fetch_and_add(&histp->slots[slot], 1);
cleanup:
	bpf_map_delete_elem(&start, &rq);
	return 0;
}

#define RQ_ARG(ctx) ((struct request *)(targ_single ? (ctx)[0] : (ctx)[1]))

SEC("tp_btf/block_rq_insert")
int block_rq_insert_btf(u64 *ctx)
{
	return trace_rq_start(RQ_ARG(ctx), false, true);
}

SEC("tp_btf/block_rq_issue")
int block_rq_issue_btf(u64 *ctx)
{
	return trace_rq_start(RQ_ARG(ctx), true, true);
}

SEC("tp_btf/block_rq_complete")
int BPF_PROG(block_rq_complete_btf, struct request *rq, int error, unsigned int nr_bytes)
{
	return handle_complete(rq, true);
}

SEC("raw_tp/block_rq_insert")
int BPF_PROG(block_rq_insert)
{
	return trace_rq_start(RQ_ARG(ctx), false, false);
}

SEC("raw_tp/block_rq_issue")
int BPF_PROG(block_rq_issue)
{
	return trace_rq_start(RQ_ARG(ctx), true, false);
}

SEC("raw_tp/block_rq_complete")
int BPF_PROG(block_rq_complete, struct request *rq, int error, unsigned int nr_bytes)
{
	return handle_complete(rq, false);
}

char LICENSE[] SEC("license") = "GPL";
