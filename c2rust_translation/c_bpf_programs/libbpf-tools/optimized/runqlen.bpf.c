// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized runqlen. Program name unchanged.
//
//  [S1] default (system-wide) mode: every CPU's samples went to hists[0]
//       with LOCK XADD; they now go to the sampling CPU's own row
//       hists_all[cpu] with a plain add. Userspace sums the rows (in
//       per-CPU mode `hists` is used exactly as before).
//  [L1] the current task is a BTF pointer (bpf_get_current_task_btf), so
//       se.cfs_rq->{rq->nr_running | nr_running/h_nr_queued} are plain
//       loads instead of 2-3 probe reads.
//  The original needs a core_fixes.bpf.h helper
//  (cfs_rq_get_nr_running_or_nr_queued) that this tree's copy lacks; it is
//  provided here with the same CO-RE logic.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define MAX_CPU_NR	128
#define MAX_SLOTS	32

struct hist {
	__u32 slots[MAX_SLOTS];
};

const volatile bool targ_per_cpu = false;
const volatile bool targ_host = false;

struct hist hists[MAX_CPU_NR] = {};
struct hist hists_all[NR_SHARDS] __attribute__((aligned(64))) = {};

/* >= 6.13 renamed cfs_rq::nr_running to nr_queued */
struct cfs_rq___new {
	unsigned int nr_queued;
} __attribute__((preserve_access_index));

struct cfs_rq___old {
	unsigned int nr_running;
} __attribute__((preserve_access_index));

static __always_inline u64 cfs_len(struct cfs_rq *cfs)
{
	if (bpf_core_field_exists(((struct cfs_rq___new *)cfs)->nr_queued))
		return ((struct cfs_rq___new *)cfs)->nr_queued;
	return ((struct cfs_rq___old *)cfs)->nr_running;
}

SEC("perf_event")
int do_sample(struct bpf_perf_event_data *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct cfs_rq *cfs = task->se.cfs_rq;
	u64 slot, cpu;

	if (!cfs)
		return 0;
	slot = targ_host ? cfs->rq->nr_running : cfs_len(cfs);
	/* len 0 == idle, len 1 == one running task */
	if (slot > 0)
		slot--;
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	if (targ_per_cpu) {
		cpu = bpf_get_smp_processor_id();
		if (cpu >= MAX_CPU_NR)
			return 0;
		hists[cpu].slots[slot]++;
		return 0;
	}
	cpu = shard_id();
	SHARD_ADD(cpu, hists_all[cpu].slots[slot], 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
