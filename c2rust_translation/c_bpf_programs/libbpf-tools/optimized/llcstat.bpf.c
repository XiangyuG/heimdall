// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Optimized llcstat. Program/map names unchanged.
//
//  [L6] hit path is one lookup + add; the miss path inserts the first
//       sample (with comm) in one NOEXIST update.
//  [C3] comm is recorded when the {cpu,pid,tid} key is created instead of
//       on every sample (only differs if the task renames itself, e.g. by
//       exec'ing, while keeping its pid).
//  The key already contains the cpu, so values are never shared between
//  CPUs and need no atomics.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES	10240
#define TASK_COMM_LEN	16

struct llcstat_value_info {
	__u64 ref;
	__u64 miss;
	char comm[TASK_COMM_LEN];
};

struct llcstat_key_info {
	__u32 cpu;
	__u32 pid;
	__u32 tid;
};

const volatile bool targ_per_thread = false;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct llcstat_key_info);
	__type(value, struct llcstat_value_info);
} infos SEC(".maps");

static __always_inline
int trace_event(__u64 sample_period, bool miss)
{
	struct llcstat_key_info key;
	struct llcstat_value_info *infop;
	u64 pid_tgid = bpf_get_current_pid_tgid();

	key.cpu = bpf_get_smp_processor_id();
	key.pid = pid_tgid >> 32;
	key.tid = targ_per_thread ? (u32)pid_tgid : key.pid;

	infop = bpf_map_lookup_elem(&infos, &key);
	if (!infop) {
		struct llcstat_value_info init = {};

		if (miss)
			init.miss = sample_period;
		else
			init.ref = sample_period;
		bpf_get_current_comm(init.comm, sizeof(init.comm));
		if (!bpf_map_update_elem(&infos, &key, &init, BPF_NOEXIST))
			return 0;
		infop = bpf_map_lookup_elem(&infos, &key);
		if (!infop)
			return 0;
	}
	if (miss)
		infop->miss += sample_period;
	else
		infop->ref += sample_period;
	return 0;
}

SEC("perf_event")
int on_cache_miss(struct bpf_perf_event_data *ctx)
{
	return trace_event(ctx->sample_period, true);
}

SEC("perf_event")
int on_cache_ref(struct bpf_perf_event_data *ctx)
{
	return trace_event(ctx->sample_period, false);
}

char LICENSE[] SEC("license") = "GPL";