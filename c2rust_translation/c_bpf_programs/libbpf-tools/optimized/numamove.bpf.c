// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized numamove. Program names unchanged.
//
//  [S3] start: HASH(pid) -> TASK_STORAGE (kernel >= 5.11); the exit
//       consumes the stamp by clearing it.
//  [S1] latency/num are sharded per CPU (stats[cpu].{latency,num}) with
//       plain adds; userspace sums over CPUs.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

DEFINE_TASK_TS_MAP(start);

struct mstat {
	__u64 latency;
	__u64 num;
	__u64 pad[6];
};

struct mstat stats[NR_SHARDS] __attribute__((aligned(64))) = {};

static __always_inline int __migrate_misplaced(void)
{
	u64 *tsp = task_ts_get(&start, true);

	if (tsp)
		*tsp = bpf_ktime_get_ns();
	return 0;
}

static __always_inline int __migrate_misplaced_exit(void)
{
	u64 ts = bpf_ktime_get_ns(), *tsp, c;
	s64 delta;

	tsp = task_ts_get(&start, false);
	if (!tsp || !*tsp)
		return 0;
	delta = (s64)(ts - *tsp);
	*tsp = 0;
	if (delta < 0)
		return 0;
	c = shard_id();
	SHARD_ADD(c, stats[c].latency, delta / 1000000U);
	SHARD_ADD(c, stats[c].num, 1);
	return 0;
}

SEC("fentry/migrate_misplaced_page")
int BPF_PROG(fentry_migrate_misplaced_page) { return __migrate_misplaced(); }

SEC("fentry/migrate_misplaced_folio")
int BPF_PROG(fentry_migrate_misplaced_folio) { return __migrate_misplaced(); }

SEC("kprobe/migrate_misplaced_page")
int BPF_PROG(kprobe_migrate_misplaced_page) { return __migrate_misplaced(); }

SEC("kprobe/migrate_misplaced_folio")
int BPF_PROG(kprobe_migrate_misplaced_folio) { return __migrate_misplaced(); }

SEC("fexit/migrate_misplaced_page")
int BPF_PROG(fexit_migrate_misplaced_page_exit) { return __migrate_misplaced_exit(); }

SEC("fexit/migrate_misplaced_folio")
int BPF_PROG(fexit_migrate_misplaced_folio_exit) { return __migrate_misplaced_exit(); }

SEC("kretprobe/migrate_misplaced_page")
int BPF_PROG(kretprobe_migrate_misplaced_page_exit) { return __migrate_misplaced_exit(); }

SEC("kretprobe/migrate_misplaced_folio")
int BPF_PROG(kretprobe_migrate_misplaced_folio_exit) { return __migrate_misplaced_exit(); }

char LICENSE[] SEC("license") = "GPL";
