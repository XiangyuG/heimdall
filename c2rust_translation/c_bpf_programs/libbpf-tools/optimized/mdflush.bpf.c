// SPDX-License-Identifier: GPL-2.0
//
// Optimized mdflush. Program names and event layout unchanged.
//
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, built in place (zeroed first,
//       as `event = {}` did). Userspace must use ring_buffer__new().
#include "vmlinux.h"
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "core_fixes.bpf.h"

#define TASK_COMM_LEN	16
#define DISK_NAME_LEN	32

struct event {
	__u32 pid;
	char comm[TASK_COMM_LEN];
	char disk[DISK_NAME_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void emit(struct gendisk *gendisk)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	e->pid = bpf_get_current_pid_tgid() >> 32;
	BPF_CORE_READ_STR_INTO(e->disk, gendisk, disk_name);
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

SEC("fentry/md_flush_request")
int BPF_PROG(md_flush_request, void *mddev, void *bio)
{
	emit(get_gendisk(bio));
	return 0;
}

SEC("kprobe/md_flush_request")
int BPF_KPROBE(kprobe_md_flush_request, void *mddev, void *bio)
{
	emit(get_gendisk(bio));
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";