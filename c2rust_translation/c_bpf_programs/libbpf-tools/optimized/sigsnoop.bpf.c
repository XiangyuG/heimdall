// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2021~2022 Hengqi Chen */
/*
 * Aggressively optimized sigsnoop. Program names and event layout unchanged.
 *
 *  [L1] signal_generate: the target's comm is already in the tracepoint
 *       record (ctx->comm, the comm of the task being signalled), so the
 *       bpf_task_from_pid() kfunc lookup + refcount + probe read is
 *       replaced by a 16-byte copy from the context.
 *  [S3] values: HASH(tid) -> TASK_STORAGE of the current task; the exit
 *       consumes the entry by clearing a `valid` flag (not sig: kill(pid, 0)
 *       is traced too).
 *  [S5] events: PERF_EVENT_ARRAY -> RINGBUF (in place for signal_generate,
 *       bpf_ringbuf_output of the stashed value for the syscall pairs).
 *       Userspace must use ring_buffer__new().
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef bpf_ksym_exists	/* libbpf < 1.2 headers */
#define bpf_ksym_exists(sym) ({ _Static_assert(!__builtin_constant_p(!!sym), \
					       #sym " should be marked as __weak"); !!sym; })
#endif

extern struct task_struct *bpf_task_from_pid(s32 pid) __weak __ksym;
extern void bpf_task_release(struct task_struct *p) __weak __ksym;

#define MAX_ENTRIES	10240
#define TASK_COMM_LEN	16

struct event {
	__u32 pid;
	__u32 tpid;
	int sig;
	int ret;
	char comm[TASK_COMM_LEN];
	char tcomm[TASK_COMM_LEN];
};


const volatile pid_t filtered_pid = 0;
const volatile int target_signals = 0;
const volatile bool failed_only = false;

struct pending {
	struct event e;
	__u32 valid;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct pending);
} values SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool is_target_signal(int sig)
{
	if (target_signals == 0)
		return true;

	if ((target_signals & (1 << (sig - 1))) == 0)
		return false;

	return true;
}

static __always_inline void get_tcomm(pid_t tpid, char *tcomm, __u32 size)
{
	if (bpf_ksym_exists(bpf_task_from_pid)) {
		struct task_struct *ttask = bpf_task_from_pid(tpid);
		if (ttask) {
			bpf_probe_read_kernel(tcomm, size, ttask->comm);
			bpf_task_release(ttask);
			return;
		}
	}
	tcomm[0] = 'N';
	tcomm[1] = '/';
	tcomm[2] = 'A';
	tcomm[3] = '\0';
}

static __always_inline int probe_entry(pid_t tpid, int sig)
{
	struct pending *p;
	__u64 pid_tgid;
	__u32 pid;

	if (!is_target_signal(sig))
		return 0;
	pid_tgid = bpf_get_current_pid_tgid();
	pid = pid_tgid >> 32;
	if (filtered_pid && pid != filtered_pid)
		return 0;
	p = bpf_task_storage_get(&values, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!p)
		return 0;
	__builtin_memset(p->e.tcomm, 0, sizeof(p->e.tcomm));
	get_tcomm(tpid, p->e.tcomm, sizeof(p->e.tcomm));
	p->e.pid = pid;
	p->e.tpid = tpid;
	p->e.sig = sig;
	p->e.ret = 0;
	bpf_get_current_comm(p->e.comm, sizeof(p->e.comm));
	p->valid = 1;
	return 0;
}

static __always_inline int probe_exit(void *ctx, int ret)
{
	struct pending *p;

	p = bpf_task_storage_get(&values, bpf_get_current_task_btf(), 0, 0);
	if (!p || !p->valid)
		return 0;
	p->valid = 0;
	if (failed_only && ret >= 0)
		return 0;
	p->e.ret = ret;
	bpf_ringbuf_output(&events, &p->e, sizeof(p->e), 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_kill")
int kill_entry(struct syscall_trace_enter *ctx)
{
	pid_t tpid = (pid_t)ctx->args[0];
	int sig = (int)ctx->args[1];

	return probe_entry(tpid, sig);
}

SEC("tracepoint/syscalls/sys_exit_kill")
int kill_exit(struct syscall_trace_exit *ctx)
{
	return probe_exit(ctx, ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_tkill")
int tkill_entry(struct syscall_trace_enter *ctx)
{
	pid_t tpid = (pid_t)ctx->args[0];
	int sig = (int)ctx->args[1];

	return probe_entry(tpid, sig);
}

SEC("tracepoint/syscalls/sys_exit_tkill")
int tkill_exit(struct syscall_trace_exit *ctx)
{
	return probe_exit(ctx, ctx->ret);
}

SEC("tracepoint/syscalls/sys_enter_tgkill")
int tgkill_entry(struct syscall_trace_enter *ctx)
{
	pid_t tpid = (pid_t)ctx->args[1];
	int sig = (int)ctx->args[2];

	return probe_entry(tpid, sig);
}

SEC("tracepoint/syscalls/sys_exit_tgkill")
int tgkill_exit(struct syscall_trace_exit *ctx)
{
	return probe_exit(ctx, ctx->ret);
}

SEC("tracepoint/signal/signal_generate")
int sig_trace(struct trace_event_raw_signal_generate *ctx)
{
	pid_t tpid = ctx->pid;
	int ret = ctx->errno;
	int sig = ctx->sig;
	struct event *e;
	__u32 pid;

	if (failed_only && ret == 0)
		return 0;
	if (!is_target_signal(sig))
		return 0;
	pid = bpf_get_current_pid_tgid() >> 32;
	if (filtered_pid && pid != filtered_pid)
		return 0;
	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memcpy(e->tcomm, ctx->comm, sizeof(e->tcomm));
	e->pid = pid;
	e->tpid = tpid;
	e->sig = sig;
	e->ret = ret;
	__builtin_memset(e->comm, 0, sizeof(e->comm));
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";