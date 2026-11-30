// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021 Hengqi Chen
//
// Aggressively optimized statsnoop. Program names and event layout unchanged.
//
//  [S3] values: HASH(tid) -> TASK_STORAGE; the exit consumes the slot by
//       clearing `type` (never 0 for a pending entry) instead of a delete.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, event built in place (the
//       original zeroes a 304-byte stack event and then copies it into the
//       perf buffer). Userspace must use ring_buffer__new(). Kernel >= 5.8.
//  [L5+C4] the 255-byte pathname is not pre-zeroed: it is always
//       NUL-terminated (bpf_probe_read_user_str writes the terminator and
//       zero-fills the whole buffer on failure) and userspace prints it as a
//       C string. Bytes after the NUL are don't-care (they can hold bytes of
//       an earlier record of this ring buffer, never kernel memory).
//  [L4] target_pid filter before anything else; trace_failed_only check
//       before reading the clock/comm.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN	16
#define NAME_MAX	255

enum sys_type {
	SYS_STATFS = 1,
	SYS_NEWSTAT,
	SYS_STATX,
	SYS_NEWFSTAT,
	SYS_NEWFSTATAT,
	SYS_NEWLSTAT,
};

struct event {
	__u64 ts_ns;
	__u32 pid;
	enum sys_type type;
	int ret;
	char comm[TASK_COMM_LEN];
#define INVALID_FD	(-1)
	int fd;
	int dirfd;
	char pathname[NAME_MAX];
};

const volatile pid_t target_pid = 0;
const volatile bool  trace_failed_only = false;

struct value {
	int fd;
	int dirfd;
	const char *pathname;
	enum sys_type type;	/* 0 = no pending syscall */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct value);
} values SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline int probe_entry(enum sys_type type, int fd, int dirfd,
				       const char *pathname)
{
	struct value *v;

	if (!pathname && fd == INVALID_FD && dirfd == INVALID_FD)
		return 0;
	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	v = bpf_task_storage_get(&values, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!v)
		return 0;
	v->fd = fd;
	v->dirfd = dirfd;
	v->pathname = pathname;
	v->type = type;
	return 0;
}

static __always_inline int probe_return(int ret)
{
	struct value *v;
	struct event *e;
	enum sys_type type;

	v = bpf_task_storage_get(&values, bpf_get_current_task_btf(), 0, 0);
	if (!v || !v->type)
		return 0;
	type = v->type;
	v->type = 0;
	if (trace_failed_only && ret >= 0)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ts_ns = bpf_ktime_get_ns();
	e->ret = ret;
	e->type = type;
	bpf_get_current_comm(&e->comm, sizeof(e->comm));
	e->fd = v->fd;
	e->dirfd = v->dirfd;
	if (v->pathname)
		bpf_probe_read_user_str(e->pathname, sizeof(e->pathname), v->pathname);
	else
		e->pathname[0] = '\0';
	bpf_ringbuf_submit(e, 0);
	return 0;
}

#define STAT_TP(name, TYPE, FD, DIRFD, PATH)				\
SEC("tracepoint/syscalls/sys_enter_" #name)				\
int handle_##name##_entry(struct syscall_trace_enter *ctx)		\
{ return probe_entry(TYPE, FD, DIRFD, PATH); }				\
SEC("tracepoint/syscalls/sys_exit_" #name)				\
int handle_##name##_return(struct syscall_trace_exit *ctx)		\
{ return probe_return((int)ctx->ret); }

STAT_TP(statfs, SYS_STATFS, INVALID_FD, INVALID_FD, (const char *)ctx->args[0])
STAT_TP(newstat, SYS_NEWSTAT, INVALID_FD, INVALID_FD, (const char *)ctx->args[0])
STAT_TP(statx, SYS_STATX, INVALID_FD, (int)ctx->args[0], (const char *)ctx->args[1])
STAT_TP(newfstat, SYS_NEWFSTAT, (int)ctx->args[0], INVALID_FD, NULL)
STAT_TP(newfstatat, SYS_NEWFSTATAT, INVALID_FD, (int)ctx->args[0], (const char *)ctx->args[1])
STAT_TP(newlstat, SYS_NEWLSTAT, INVALID_FD, INVALID_FD, (const char *)ctx->args[0])

char LICENSE[] SEC("license") = "GPL";
