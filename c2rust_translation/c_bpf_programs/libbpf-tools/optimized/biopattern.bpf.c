// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Optimized biopattern. Program/map names unchanged.
//
// NOTE: counters stays a shared HASH on purpose. `last_sector` is
// cross-event ordering state (is this I/O adjacent to the previous one on
// the same device?), so per-CPU sharding -- as ../biopattern_op.bpf.c does
// -- changes results. Only state-preserving rewrites here:
//
//  [L1] the tracepoint record (the program context) is read with plain
//       CO-RE-relocated loads instead of three bpf_probe_read_kernel()
//       (pre-6.x record layout; the newer layout keeps the probe reads).
//  [L6] hit path is a single lookup; the miss path inserts the first sample
//       (last_sector = sector + nr_sector, nothing counted -- exactly what
//       the original does to a fresh zero entry) with one NOEXIST update.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "core_fixes.bpf.h"

const volatile bool filter_dev = false;
const volatile __u32 targ_dev = 0;

#define DISK_NAME_LEN	32

struct counter {
	__u64 last_sector;
	__u64 bytes;
	__u32 sequential;
	__u32 random;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, u32);
	__type(value, struct counter);
} counters SEC(".maps");

SEC("tracepoint/block/block_rq_complete")
int handle__block_rq_complete(void *args)
{
	struct counter *counterp;
	sector_t sector;
	u32 nr_sector;
	u32 dev;

	if (has_block_rq_completion()) {
		/* >= 6.x layout: keep the probe reads here. Plain loads in both
		 * branches get merged by clang into one ctx access with a
		 * register offset, which the verifier rejects. */
		struct trace_event_raw_block_rq_completion___x *ctx = args;

		sector = BPF_CORE_READ(ctx, sector);
		nr_sector = BPF_CORE_READ(ctx, nr_sector);
		dev = BPF_CORE_READ(ctx, dev);
	} else {
		struct trace_event_raw_block_rq_complete___x *ctx = args;

		sector = ctx->sector;
		nr_sector = ctx->nr_sector;
		dev = ctx->dev;
	}

	if (filter_dev && targ_dev != dev)
		return 0;

	counterp = bpf_map_lookup_elem(&counters, &dev);
	if (!counterp) {
		struct counter init = { .last_sector = sector + nr_sector };

		if (!bpf_map_update_elem(&counters, &dev, &init, BPF_NOEXIST))
			return 0;
		counterp = bpf_map_lookup_elem(&counters, &dev);
		if (!counterp)
			return 0;
	}
	if (counterp->last_sector) {
		if (counterp->last_sector == sector)
			__sync_fetch_and_add(&counterp->sequential, 1);
		else
			__sync_fetch_and_add(&counterp->random, 1);
		__sync_fetch_and_add(&counterp->bytes, nr_sector * 512);
	}
	counterp->last_sector = sector + nr_sector;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
