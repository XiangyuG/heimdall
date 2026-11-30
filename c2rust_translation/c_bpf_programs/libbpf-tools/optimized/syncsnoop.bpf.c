// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2024 Tiago Ilieve
//
// Optimized syncsnoop. Program names and event layout unchanged.
//
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, event written in place
//       (zeroed first: 4 bytes of tail padding). Userspace must use
//       ring_buffer__new().
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __SYNCSNOOP_H
#define __SYNCSNOOP_H

#define TASK_COMM_LEN	16

enum sync_syscalls {
	SYS_T_MIN,
	SYS_SYNC,
	SYS_FSYNC,
	SYS_FDATASYNC,
	SYS_MSYNC,
	SYS_SYNC_FILE_RANGE,
	SYS_SYNC_FILE_RANGE2,
	SYS_ARM_SYNC_FILE_RANGE,
	SYS_SYNCFS,
	SYS_T_MAX,
};

struct event {
	char comm[TASK_COMM_LEN];
	__u64 ts_us;
	int sys;
};

static const char *sys_names[] = {
	"N/A",
	"sync",
	"fsync",
	"fdatasync",
	"msync",
	"sync_file_range",
	"sync_file_range2",
	"arm_sync_file_range",
	"syncfs",
	"N/A",
};

#endif /* __SYNCSNOOP_H */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");


static __always_inline void __syscall(struct trace_event_raw_sys_enter *ctx,
				      enum sync_syscalls sys)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	e->ts_us = bpf_ktime_get_ns() / 1000;
	e->sys = sys;
	bpf_ringbuf_submit(e, 0);
}

SEC("tracepoint/syscalls/sys_enter_sync")
int tracepoint__syscalls__sys_enter_sync(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_SYNC);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_fsync")
int tracepoint__syscalls__sys_enter_fsync(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_FSYNC);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_fdatasync")
int tracepoint__syscalls__sys_enter_fdatasync(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_FDATASYNC);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_msync")
int tracepoint__syscalls__sys_enter_msync(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_MSYNC);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_sync_file_range")
int tracepoint__syscalls__sys_enter_sync_file_range(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_SYNC_FILE_RANGE);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_sync_file_range2")
int tracepoint__syscalls__sys_enter_sync_file_range2(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_SYNC_FILE_RANGE2);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_arm_sync_file_range")
int tracepoint__syscalls__sys_enter_arm_sync_file_range(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_ARM_SYNC_FILE_RANGE);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_syncfs")
int tracepoint__syscalls__sys_enter_syncfs(struct trace_event_raw_sys_enter *ctx)
{
	__syscall(ctx, SYS_SYNCFS);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";