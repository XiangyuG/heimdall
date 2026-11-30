/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2021 Hengqi Chen */
/*
 * Aggressively optimized filetop (builds on ../filetop_aggressive.bpf.c).
 * Program and map names unchanged.
 *
 *  [X3+L1] vfs_read/vfs_write are hooked with fentry instead of kprobe;
 *       file->f_inode->{i_mode,i_ino,i_rdev,i_sb->s_dev} are plain BTF loads
 *       (0 probe reads on the hit path; original: 9 bpf_probe_read_kernel).
 *  [L4] the pid filter runs before anything else is read.
 *  [S4] entries is an LRU hash (a full map no longer turns every new key
 *       into lookup + failed update + lookup).
 *  [L8] filename is NAME_MAX+1 bytes (d_name is one component) read with
 *       bpf_probe_read_kernel_str, instead of a 4 KiB raw copy.
 *  [L6] miss path inserts a fully built value with one NOEXIST update.
 *  [L7] probe_entry is always inlined; op is a constant per program.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES	10240
#define NAME_MAX	255
#define FILENAME_LEN	(NAME_MAX + 1)
#define TASK_COMM_LEN	16
#define S_IFMT		00170000
#define S_IFSOCK	0140000
#define S_IFREG		0100000

#define S_ISREG(m)	(((m) & S_IFMT) == S_IFREG)
#define S_ISSOCK(m)	(((m) & S_IFMT) == S_IFSOCK)

enum op {
	READ,
	WRITE,
};

struct file_id {
	__u64 inode;
	__u32 dev;
	__u32 rdev;
	__u32 pid;
	__u32 tid;
};

struct file_stat {
	__u64 reads;
	__u64 read_bytes;
	__u64 writes;
	__u64 write_bytes;
	__u32 pid;
	__u32 tid;
	char filename[FILENAME_LEN];
	char comm[TASK_COMM_LEN];
	char type;
};

const volatile pid_t target_pid = 0;
const volatile bool regular_file_only = true;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct file_id);
	__type(value, struct file_stat);
} entries SEC(".maps");

static __always_inline void account(struct file_stat *v, size_t count, enum op op)
{
	if (op == READ) {
		v->reads++;
		v->read_bytes += count;
	} else {
		v->writes++;
		v->write_bytes += count;
	}
}

static __always_inline int probe_entry(struct file *file, size_t count, enum op op)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = pid_tgid >> 32;
	struct file_stat *valuep;
	struct inode *inode;
	umode_t mode;

	if (target_pid && target_pid != pid)
		return 0;

	inode = file->f_inode;
	mode = inode->i_mode;
	if (regular_file_only && !S_ISREG(mode))
		return 0;

	struct file_id key = {
		.inode = inode->i_ino,
		.dev = inode->i_sb->s_dev,
		.rdev = inode->i_rdev,
		.pid = pid,
		.tid = (__u32)pid_tgid,
	};

	valuep = bpf_map_lookup_elem(&entries, &key);
	if (valuep) {
		account(valuep, count, op);
		return 0;
	}

	struct file_stat v = {};

	account(&v, count, op);
	v.pid = pid;
	v.tid = (__u32)pid_tgid;
	bpf_get_current_comm(&v.comm, sizeof(v.comm));
	bpf_probe_read_kernel_str(v.filename, sizeof(v.filename),
				  file->f_path.dentry->d_name.name);
	if (regular_file_only || S_ISREG(mode))
		v.type = 'R';
	else if (S_ISSOCK(mode))
		v.type = 'S';
	else
		v.type = 'O';
	if (!bpf_map_update_elem(&entries, &key, &v, BPF_NOEXIST))
		return 0;

	valuep = bpf_map_lookup_elem(&entries, &key);
	if (valuep)
		account(valuep, count, op);
	return 0;
}

SEC("fentry/vfs_read")
int BPF_PROG(vfs_read_entry, struct file *file, char *buf, size_t count, loff_t *pos)
{
	return probe_entry(file, count, READ);
}

SEC("fentry/vfs_write")
int BPF_PROG(vfs_write_entry, struct file *file, const char *buf, size_t count, loff_t *pos)
{
	return probe_entry(file, count, WRITE);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
