// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized hardirqs (file name kept: hardiqs). Program names
// unchanged.
//
//  [S1] start: PERCPU_ARRAY (a lookup helper call; not inlined on 5.15) ->
//       per-CPU .bss slot start_ts[cpu]. Hard IRQ handlers do not nest on a
//       CPU, so one slot per CPU suffices.
//  [S2] infos is keyed by {irqaction pointer, cpu} instead of {name, cpu};
//       the name is copied into the value once, when the key is created.
//       The hot exit path does no bpf_probe_read_kernel_str() and hashes 16
//       instead of 36 key bytes. Userspace must merge rows with equal names
//       (count/total_time/slots: sum, max_time: max) -- several actions can
//       share a name (shared IRQ lines).
//  [L6] infos miss path: one NOEXIST insert of the first sample.
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define MAX_ENTRIES	256
#define MAX_SLOTS	20

struct irq_key {
	__u64 action;
	__u32 cpu;
	__u32 pad;
};

struct info {
	__u64 count;
	__u64 total_time;
	__u64 max_time;
	__u32 slots[MAX_SLOTS];
	char name[32];
};

const volatile bool filter_cg = false;
const volatile bool targ_dist = false;
const volatile bool targ_ns = false;
const volatile bool cpu = false;
const volatile int targ_cpu = -1;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct ts_row {
	__u64 ts;
	__u64 pad[7];
};

struct ts_row start_ts[NR_SHARDS] __attribute__((aligned(64))) = {};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct irq_key);
	__type(value, struct info);
} infos SEC(".maps");


static __always_inline bool is_target_cpu() {
	if (targ_cpu < 0)
		return true;

	return targ_cpu == bpf_get_smp_processor_id();
}

static __always_inline int handle_entry(int irq, struct irqaction *action)
{
	u64 c;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (!is_target_cpu())
		return 0;
	c = shard_id();
	start_ts[c].ts = bpf_ktime_get_ns();
	return 0;
}

static __always_inline void add(struct info *info, u64 delta)
{
	info->count += 1;
	if (!targ_dist) {
		info->total_time += delta;
		if (delta > info->max_time)
			info->max_time = delta;
	} else {
		u64 slot = log2_u64(delta);

		if (slot >= MAX_SLOTS)
			slot = MAX_SLOTS - 1;
		info->slots[slot]++;
	}
}

static __always_inline int handle_exit(int irq, struct irqaction *action)
{
	struct irq_key ikey = {};
	struct info *info;
	u64 delta, c;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (!is_target_cpu())
		return 0;
	c = shard_id();
	delta = bpf_ktime_get_ns() - start_ts[c].ts;
	if (!targ_ns)
		delta /= 1000U;
	ikey.action = (u64)action;
	if (cpu)
		ikey.cpu = bpf_get_smp_processor_id();
	info = bpf_map_lookup_elem(&infos, &ikey);
	if (info) {
		add(info, delta);
		return 0;
	}
	struct info init = {};

	bpf_probe_read_kernel_str(&init.name, sizeof(init.name), BPF_CORE_READ(action, name));
	add(&init, delta);
	if (!bpf_map_update_elem(&infos, &ikey, &init, BPF_NOEXIST))
		return 0;
	info = bpf_map_lookup_elem(&infos, &ikey);
	if (info)
		add(info, delta);
	return 0;
}

SEC("tp_btf/irq_handler_entry")
int BPF_PROG(irq_handler_entry_btf, int irq, struct irqaction *action)
{
	return handle_entry(irq, action);
}

SEC("tp_btf/irq_handler_exit")
int BPF_PROG(irq_handler_exit_btf, int irq, struct irqaction *action)
{
	return handle_exit(irq, action);
}

SEC("raw_tp/irq_handler_entry")
int BPF_PROG(irq_handler_entry, int irq, struct irqaction *action)
{
	return handle_entry(irq, action);
}

SEC("raw_tp/irq_handler_exit")
int BPF_PROG(irq_handler_exit, int irq, struct irqaction *action)
{
	return handle_exit(irq, action);
}

char LICENSE[] SEC("license") = "GPL";