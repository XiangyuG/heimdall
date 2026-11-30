// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Anton Protopopov
//
// Aggressively optimized vfsstat. Program names unchanged.
//
//  [S1] stats is sharded per CPU: stats[cpu][type] in .bss, one 64-byte
//       cache line per CPU (S_MAXSTAT == 8 u64s), updated with a plain
//       (non-atomic) increment. The original does a LOCK XADD on one shared
//       cache line from every CPU, which bounces the line between cores on
//       every vfs_read/vfs_write. Userspace must sum stats[0..nr_cpus-1][t].
//       (BPF programs on one CPU do not preempt each other for these hooks;
//       migration is disabled while a tracing program runs.)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_CPUS 512

enum stat_types {
	S_READ,
	S_WRITE,
	S_FSYNC,
	S_OPEN,
	S_CREATE,
	S_UNLINK,
	S_MKDIR,
	S_RMDIR,
	S_MAXSTAT,
};

__u64 stats[MAX_CPUS][S_MAXSTAT] __attribute__((aligned(64))) = {};

static __always_inline int inc_stats(int key)
{
	__u32 cpu = bpf_get_smp_processor_id();

	if (cpu < MAX_CPUS)
		stats[cpu][key]++;
	return 0;
}

#define VFS_PROBE(name, key)						\
SEC("kprobe/" #name) int BPF_KPROBE(kprobe_##name) { return inc_stats(key); } \
SEC("fentry/" #name) int BPF_PROG(fentry_##name) { return inc_stats(key); }

VFS_PROBE(vfs_read, S_READ)
VFS_PROBE(vfs_write, S_WRITE)
VFS_PROBE(vfs_fsync, S_FSYNC)
VFS_PROBE(vfs_open, S_OPEN)
VFS_PROBE(vfs_create, S_CREATE)
VFS_PROBE(vfs_unlink, S_UNLINK)
VFS_PROBE(vfs_mkdir, S_MKDIR)
VFS_PROBE(vfs_rmdir, S_RMDIR)

char LICENSE[] SEC("license") = "GPL";
