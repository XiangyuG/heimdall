// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized softirqs. Program names unchanged.
//
//  [S1] counts/time/hists are sharded per CPU (stats[cpu].{counts,time,
//       hists}) with plain adds instead of LOCK XADD on arrays shared by
//       all CPUs; userspace sums over CPUs.
//  [S1] start: PERCPU_ARRAY lookup (a helper call on 5.15) -> per-CPU .bss
//       slot. Softirqs do not nest on a CPU.
//  vec_nr is bounded with an opaque mask so the verifier sees the bound on
//  the indexing register (the original is rejected by the 5.15 verifier
//  with "unbounded memory access" for exactly this reason).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define MAX_SLOTS	20
#define NR_SOFTIRQS_ROUND 16	/* NR_SOFTIRQS (10) rounded up to a power of 2 */

struct hist {
	__u32 slots[MAX_SLOTS];
};

const volatile bool targ_dist = false;
const volatile bool targ_ns = false;
const volatile int targ_cpu = -1;

struct cpu_stats {
	__u64 start;
	__u64 counts[NR_SOFTIRQS_ROUND];
	__u64 time[NR_SOFTIRQS_ROUND];
	struct hist hists[NR_SOFTIRQS_ROUND];
} __attribute__((aligned(64)));

struct cpu_stats stats[NR_SHARDS] = {};

static __always_inline bool is_target_cpu(void)
{
	if (targ_cpu < 0)
		return true;
	return bpf_get_smp_processor_id() == targ_cpu;
}

static __always_inline int handle_entry(unsigned int vec_nr)
{
	if (!is_target_cpu())
		return 0;
	stats[shard_id()].start = bpf_ktime_get_ns();
	return 0;
}

static __always_inline int handle_exit(unsigned int vec_nr)
{
	u64 delta, c, v = vec_nr;
	struct cpu_stats *s;

	if (!is_target_cpu())
		return 0;
	if (v >= NR_SOFTIRQS)
		return 0;
	asm volatile("%0 &= 0xf" : "+r"(v));
	c = shard_id();
	s = &stats[c];
	if (!s->start)
		return 0;
	delta = bpf_ktime_get_ns() - s->start;
	if (!targ_ns)
		delta /= 1000U;
	if (!targ_dist) {
		SHARD_ADD(c, s->counts[v], 1);
		SHARD_ADD(c, s->time[v], delta);
	} else {
		u64 slot = log2_u64(delta);

		if (slot >= MAX_SLOTS)
			slot = MAX_SLOTS - 1;
		SHARD_ADD(c, s->hists[v].slots[slot], 1);
	}
	return 0;
}

SEC("tp_btf/softirq_entry")
int BPF_PROG(softirq_entry_btf, unsigned int vec_nr)
{
	return handle_entry(vec_nr);
}

SEC("tp_btf/softirq_exit")
int BPF_PROG(softirq_exit_btf, unsigned int vec_nr)
{
	return handle_exit(vec_nr);
}

SEC("raw_tp/softirq_entry")
int BPF_PROG(softirq_entry, unsigned int vec_nr)
{
	return handle_entry(vec_nr);
}

SEC("raw_tp/softirq_exit")
int BPF_PROG(softirq_exit, unsigned int vec_nr)
{
	return handle_exit(vec_nr);
}

char LICENSE[] SEC("license") = "GPL";
