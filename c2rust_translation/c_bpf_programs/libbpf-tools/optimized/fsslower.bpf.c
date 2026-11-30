/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (c) 2020 Wenbo Zhang */
/*
 * Aggressively optimized fsslower. Program names and event layout unchanged.
 *
 *  [S3] starts: HASH(tid) -> TASK_STORAGE; exit consumes the slot by
 *       clearing ts instead of a hash delete (kernel >= 5.11).
 *  [S5] events: PERF_EVENT_ARRAY -> RINGBUF; the event is built in place in
 *       the reserved record (no 88-byte stack event + copy). Userspace must
 *       consume it with ring_buffer__new(). Kernel >= 5.8.
 *  [L1] fentry/fexit: the file pointer is taken from the BTF-typed traced
 *       function's arguments and f_path.dentry->d_name.name are plain loads
 *       instead of three bpf_probe_read_kernel() calls.
 *  [L4] min_lat_ns filtering happens before anything is reserved/read.
 *  [L5] only file[] and task[] tails need zeroing; all other fields are
 *       fully written.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

#define FILE_NAME_LEN	32
#define TASK_COMM_LEN	16

enum fs_file_op {
	F_READ,
	F_WRITE,
	F_OPEN,
	F_FSYNC,
	F_MAX_OP,
};

struct event {
	__u64 delta_us;
	__u64 end_ns;
	__s64 offset;
	ssize_t size;
	pid_t pid;
	enum fs_file_op op;
	char file[FILE_NAME_LEN];
	char task[TASK_COMM_LEN];
};

const volatile pid_t target_pid = 0;
const volatile __u64 min_lat_ns = 0;

struct data {
	__u64 ts;
	loff_t start;
	loff_t end;
	struct file *fp;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct data);
} starts SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline int probe_entry(struct file *fp, loff_t start, loff_t end)
{
	struct data *d;

	if (!fp)
		return 0;
	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	d = bpf_task_storage_get(&starts, bpf_get_current_task_btf(), 0,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!d)
		return 0;
	d->start = start;
	d->end = end;
	d->fp = fp;
	d->ts = bpf_ktime_get_ns();
	return 0;
}

/* btf_fp: the traced function's file argument when the caller has a
 * BTF-typed one (fexit, use_btf), else the stored pointer is probe-read. */
static __always_inline int probe_exit(enum fs_file_op op, ssize_t size, struct file *btf_fp,
				      const bool use_btf)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 end_ns, delta_ns;
	const __u8 *file_name;
	struct event *e;
	struct data *d;

	if (target_pid && target_pid != (__u32)(pid_tgid >> 32))
		return 0;
	d = bpf_task_storage_get(&starts, bpf_get_current_task_btf(), 0, 0);
	if (!d || !d->ts)
		return 0;
	end_ns = bpf_ktime_get_ns();
	delta_ns = end_ns - d->ts;
	d->ts = 0;
	if (delta_ns <= min_lat_ns)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->delta_us = delta_ns / 1000;
	e->end_ns = end_ns;
	e->offset = d->start;
	e->size = op != F_FSYNC ? size : d->end - d->start;
	e->pid = pid_tgid >> 32;
	e->op = op;
	if (use_btf)
		file_name = btf_fp->f_path.dentry->d_name.name;
	else {
		/* not BPF_CORE_READ(d->fp, ...): that would also emit a CO-RE
		 * relocation for the local `struct data`, which kernel BTF
		 * cannot resolve */
		struct file *fp = d->fp;

		file_name = BPF_CORE_READ(fp, f_path.dentry, d_name.name);
	}
	/* the original's `event = {}` leaves zeros after each string's NUL;
	 * ringbuf memory is recycled, so clear the two string fields (6 stores) */
	__builtin_memset(e->file, 0, sizeof(e->file) + sizeof(e->task));
	bpf_probe_read_kernel_str(e->file, sizeof(e->file), file_name);
	bpf_get_current_comm(e->task, sizeof(e->task));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe/dummy_file_read")
int BPF_KPROBE(file_read_entry, struct kiocb *iocb)
{
	return probe_entry(BPF_CORE_READ(iocb, ki_filp), BPF_CORE_READ(iocb, ki_pos), 0);
}

SEC("kretprobe/dummy_file_read")
int BPF_KRETPROBE(file_read_exit, ssize_t ret)
{
	return probe_exit(F_READ, ret, NULL, false);
}

SEC("kprobe/dummy_file_write")
int BPF_KPROBE(file_write_entry, struct kiocb *iocb)
{
	return probe_entry(BPF_CORE_READ(iocb, ki_filp), BPF_CORE_READ(iocb, ki_pos), 0);
}

SEC("kretprobe/dummy_file_write")
int BPF_KRETPROBE(file_write_exit, ssize_t ret)
{
	return probe_exit(F_WRITE, ret, NULL, false);
}

SEC("kprobe/dummy_file_open")
int BPF_KPROBE(file_open_entry, struct inode *inode, struct file *file)
{
	return probe_entry(file, 0, 0);
}

SEC("kretprobe/dummy_file_open")
int BPF_KRETPROBE(file_open_exit)
{
	return probe_exit(F_OPEN, 0, NULL, false);
}

SEC("kprobe/dummy_file_sync")
int BPF_KPROBE(file_sync_entry, struct file *file, loff_t start, loff_t end)
{
	return probe_entry(file, start, end);
}

SEC("kretprobe/dummy_file_sync")
int BPF_KRETPROBE(file_sync_exit)
{
	return probe_exit(F_FSYNC, 0, NULL, false);
}

SEC("fentry/dummy_file_read")
int BPF_PROG(file_read_fentry, struct kiocb *iocb)
{
	return probe_entry(iocb->ki_filp, iocb->ki_pos, 0);
}

SEC("fexit/dummy_file_read")
int BPF_PROG(file_read_fexit, struct kiocb *iocb, struct iov_iter *to, ssize_t ret)
{
	return probe_exit(F_READ, ret, iocb->ki_filp, true);
}

SEC("fentry/dummy_file_write")
int BPF_PROG(file_write_fentry, struct kiocb *iocb)
{
	return probe_entry(iocb->ki_filp, iocb->ki_pos, 0);
}

SEC("fexit/dummy_file_write")
int BPF_PROG(file_write_fexit, struct kiocb *iocb, struct iov_iter *from, ssize_t ret)
{
	return probe_exit(F_WRITE, ret, iocb->ki_filp, true);
}

SEC("fentry/dummy_file_open")
int BPF_PROG(file_open_fentry, struct inode *inode, struct file *file)
{
	return probe_entry(file, 0, 0);
}

SEC("fexit/dummy_file_open")
int BPF_PROG(file_open_fexit, struct inode *inode, struct file *file)
{
	return probe_exit(F_OPEN, 0, file, true);
}

SEC("fentry/dummy_file_sync")
int BPF_PROG(file_sync_fentry, struct file *file, loff_t start, loff_t end)
{
	return probe_entry(file, start, end);
}

SEC("fexit/dummy_file_sync")
int BPF_PROG(file_sync_fexit, struct file *file)
{
	return probe_exit(F_FSYNC, 0, file, true);
}

char LICENSE[] SEC("license") = "GPL";
