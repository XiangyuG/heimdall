// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized cpufreq. Program/map names unchanged.
//
//  [S1] syswide is sharded per CPU (syswide[cpu], 128-byte rows) with plain
//       adds; userspace sums over CPUs.
//  [L4] the frequency (a plain .bss load) is checked before any helper:
//       on CPUs with no recorded frequency the sample costs ~nothing.
//  [L6] hists: lookup first, NOEXIST insert of a value with the first
//       sample already set on a miss.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define MAX_ENTRIES	1024
#define MAX_CPU_NR	128
#define MAX_SLOTS	26
#define TASK_COMM_LEN	16
#define HIST_STEP_SIZE	200

struct hkey {
	char comm[TASK_COMM_LEN];
};

struct hist {
	__u32 slots[MAX_SLOTS];
};


__u32 freqs_mhz[MAX_CPU_NR] = {};
struct hist_row { __u32 slots[32]; };
struct hist_row syswide[NR_SHARDS] __attribute__((aligned(64))) = {};
bool filter_cg = false;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct hkey);
	__type(value, struct hist);
} hists SEC(".maps");

#define clamp_umax(VAR, UMAX)						\
	asm volatile (							\
		"if %0 <= %[max] goto +1\n"				\
		"%0 = %[max]\n"						\
		: "+r"(VAR)						\
		: [max]"i"(UMAX)					\
	)

SEC("tp_btf/cpu_frequency")
int BPF_PROG(cpu_frequency, unsigned int state, unsigned int cpu_id)
{
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;

	if (cpu_id >= MAX_CPU_NR)
		return 0;

	clamp_umax(cpu_id, MAX_CPU_NR - 1);
	freqs_mhz[cpu_id] = state / 1000;
	return 0;
}

SEC("perf_event")
int do_sample(struct bpf_perf_event_data *ctx)
{
	u64 slot, cpu = bpf_get_smp_processor_id();
	struct hist *hist;
	struct hkey hkey;
	u32 freq_mhz;

	if (cpu >= MAX_CPU_NR)
		return 0;
	clamp_umax(cpu, MAX_CPU_NR - 1);
	freq_mhz = freqs_mhz[cpu];
	if (!freq_mhz)
		return 0;
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	/*
	 * The range of the linear histogram is 0 ~ 5000mhz,
	 * and the step size is 200.
	 */
	slot = freq_mhz / HIST_STEP_SIZE;
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	{
		u64 s = shard_id();

		SHARD_ADD(s, syswide[s].slots[slot], 1);
	}
	if (!(u32)bpf_get_current_pid_tgid())
		return 0;
	bpf_get_current_comm(&hkey.comm, sizeof(hkey.comm));
	hist = bpf_map_lookup_elem(&hists, &hkey);
	if (!hist) {
		struct hist init = {};

		init.slots[slot] = 1;
		if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
			return 0;
		hist = bpf_map_lookup_elem(&hists, &hkey);
		if (!hist)
			return 0;
	}
	__sync_fetch_and_add(&hist->slots[slot], 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
