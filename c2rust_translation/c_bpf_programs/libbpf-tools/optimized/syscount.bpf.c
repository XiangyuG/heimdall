// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Anton Protopopov
//
// Aggressively optimized syscount. Program/map names unchanged.
//
//  [C1+C2] sys_enter only writes `start` when measure_latency is set: the
//       original stamps a hash entry on EVERY syscall even though nothing
//       ever reads it in the default (count-only) mode. With frozen .rodata
//       the verifier prunes the whole body, sys_enter becomes ~a no-op.
//  [S1] `data` is a PERCPU_HASH updated with plain adds instead of
//       __sync_fetch_and_add on a value shared by every CPU making the same
//       syscall. Userspace must sum per-CPU values (count, total_ns) and take
//       any CPU's comm.
//  [L6] miss path inserts the initialised value with one NOEXIST update.
//  [L4] the cheap args->id / filter_* checks run before the cgroup helper.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_ENTRIES 8192
#define TASK_COMM_LEN 16

struct data_t {
	__u64 count;
	__u64 total_ns;
	char comm[TASK_COMM_LEN];
};

const volatile bool filter_cg = false;
const volatile bool count_by_process = false;
const volatile bool measure_latency = false;
const volatile bool filter_failed = false;
const volatile int filter_errno = false;
const volatile pid_t filter_pid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u32);
	__type(value, u64);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u32);
	__type(value, struct data_t);
} data SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *args)
{
	u64 id, ts;
	u32 tid;

	if (!measure_latency)
		return 0;
	id = bpf_get_current_pid_tgid();
	if (filter_pid && (pid_t)(id >> 32) != filter_pid)
		return 0;
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	tid = id;
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start, &tid, &ts, 0);
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int sys_exit(struct trace_event_raw_sys_exit *args)
{
	long sysid = args->id;
	u64 id, *start_ts, lat = 0;
	struct data_t *val;
	pid_t pid;
	u32 tid, key;

	if (sysid == -1)
		return 0;
	if (filter_failed && args->ret >= 0)
		return 0;
	if (filter_errno && args->ret != -filter_errno)
		return 0;
	if (filter_pid || count_by_process || measure_latency) {
		id = bpf_get_current_pid_tgid();
		pid = id >> 32;
		tid = id;
		if (filter_pid && pid != filter_pid)
			return 0;
	}
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;

	if (measure_latency) {
		start_ts = bpf_map_lookup_elem(&start, &tid);
		if (!start_ts)
			return 0;
		lat = bpf_ktime_get_ns() - *start_ts;
	}

	key = count_by_process ? (u32)pid : (u32)sysid;
	val = bpf_map_lookup_elem(&data, &key);
	if (!val) {
		struct data_t init = { .count = 1, .total_ns = lat };

		if (!bpf_map_update_elem(&data, &key, &init, BPF_NOEXIST)) {
			if (!count_by_process)
				return 0;
			val = bpf_map_lookup_elem(&data, &key);
			if (!val)
				return 0;
			goto comm;
		}
		/* lost the insert race (or map full): add to the winner's entry */
		val = bpf_map_lookup_elem(&data, &key);
		if (!val)
			return 0;
	}
	val->count++;
	if (measure_latency)
		val->total_ns += lat;
comm:
	if (count_by_process) {
		struct task_struct *current = (void *)bpf_get_current_task();

		BPF_CORE_READ_STR_INTO(&val->comm, current, group_leader, comm);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
