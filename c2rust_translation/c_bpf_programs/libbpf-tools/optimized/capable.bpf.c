// SPDX-License-Identifier: GPL-2.0
//
// Unique filtering based on
// https://github.com/libbpf/libbpf-rs/tree/master/examples/capable
//
// Copyright 2022 Sony Group Corporation
//
// Aggressively optimized capable. Program/map names and event layout
// unchanged.
//
//  [X1] kprobe + kretprobe on cap_capable (pid_tgid -> args HASH in
//       between) are fused into one fexit that sees cap, cap_opt and the
//       return value together: no `start` update/lookup/delete per
//       capability check. The entry name remains as a no-op fentry.
//       (The original also read `ap` after deleting it from `start`.)
//  [L4] the entry-side filters (cgroup, my_pid, targ_pid) run first, as
//       before, but now in the single program.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF (bpf_ringbuf_output of the
//       44-byte stack event, which has no padding). Userspace:
//       ring_buffer__new().

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES	10240
#define TASK_COMM_LEN	16

struct cap_event {
	__u32	pid;
	__u32	cap;
	gid_t	tgid;
	uid_t	uid;
	int	audit;
	int	insetid;
	int	ret;
	char	task[TASK_COMM_LEN];
};

struct key_t {
	__u32	pid;
	__u32	tgid;
	int	user_stack_id;
	int	kern_stack_id;
};

enum uniqueness {
	UNQ_OFF, UNQ_PID, UNQ_CGROUP
};


extern int LINUX_KERNEL_VERSION __kconfig;

const volatile pid_t my_pid = -1;
const volatile enum uniqueness unique_type = UNQ_OFF;
const volatile bool kernel_stack = false;
const volatile bool user_stack = false;
const volatile bool filter_cg = false;
const volatile pid_t targ_pid = -1;

struct args_t {
	int cap;
	int cap_opt;
};

struct unique_key {
	int cap;
	u32 tgid;
	u64 cgroupid;
};


struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(key_size, sizeof(u32));
} stackmap SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct key_t);
	__type(value, struct cap_event);
	__uint(max_entries, MAX_ENTRIES);
} info SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, struct unique_key);
	__type(value, u64);
} seen SEC(".maps");

SEC("fentry/cap_capable")
int BPF_PROG(kprobe__cap_capable_entry)
{
	return 0;	/* work happens in the fexit */
}

SEC("fexit/cap_capable")
int BPF_PROG(kprobe__cap_capable_exit, const struct cred *cred, struct user_namespace *targ_ns,
	     int cap, int cap_opt, int ret)
{
	__u64 pid_tgid;
	struct key_t i_key;
	__u32 pid;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	pid_tgid = bpf_get_current_pid_tgid();
	pid = pid_tgid >> 32;
	if (pid == my_pid)
		return 0;
	if (targ_pid != -1 && targ_pid != pid)
		return 0;

	struct cap_event event;

	event.pid = pid;
	event.tgid = pid_tgid;
	event.cap = cap;
	event.uid = bpf_get_current_uid_gid();
	bpf_get_current_comm(&event.task, sizeof(event.task));
	event.ret = ret;
	if (LINUX_KERNEL_VERSION >= KERNEL_VERSION(5, 1, 0)) {
		/* @opts: Bitmask of options defined in include/linux/security.h */
		event.audit = (cap_opt & 0b10) == 0;
		event.insetid = (cap_opt & 0b100) != 0;
	} else {
		event.audit = cap_opt;
		event.insetid = -1;
	}

	if (unique_type) {
		struct unique_key key = {.cap = cap};

		if (unique_type == UNQ_CGROUP)
			key.cgroupid = bpf_get_current_cgroup_id();
		else
			key.tgid = pid_tgid;
		if (bpf_map_lookup_elem(&seen, &key) != NULL)
			return 0;
		u64 zero = 0;
		bpf_map_update_elem(&seen, &key, &zero, 0);
	}

	if (kernel_stack || user_stack) {
		i_key.pid = pid;
		i_key.tgid = pid_tgid;
		i_key.kern_stack_id = i_key.user_stack_id = -1;
		if (user_stack)
			i_key.user_stack_id = bpf_get_stackid(ctx, &stackmap, BPF_F_USER_STACK);
		if (kernel_stack)
			i_key.kern_stack_id = bpf_get_stackid(ctx, &stackmap, 0);
		bpf_map_update_elem(&info, &i_key, &event, BPF_NOEXIST);
	}

	bpf_ringbuf_output(&events, &event, sizeof(event), 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";