/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Shared helpers for the aggressively optimized libbpf-tools programs. */
#ifndef __OPT_COMMON_BPF_H
#define __OPT_COMMON_BPF_H

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/*
 * [S1] Per-CPU sharding of global counters/histograms.
 *
 * A global __sync_fetch_and_add target is one cache line written by every
 * CPU. Instead each CPU gets its own copy (NR_SHARDS rows in .bss, rows
 * cache-line aligned by the caller's struct) and does a plain add. Userspace
 * sums the rows. Plain adds are safe: tracing programs run with migration
 * disabled and the same program does not re-enter on one CPU. The last
 * shard is shared by any CPU >= NR_SHARDS-1 and therefore uses an atomic.
 *
 * .bss/.data arrays (unlike PERCPU_ARRAY lookups, which 5.15 does not
 * inline) are a direct memory access.
 */
#define NR_SHARDS 256

static __always_inline __u64 shard_id(void)
{
	__u64 cpu = bpf_get_smp_processor_id();

	if (cpu > NR_SHARDS - 1)
		cpu = NR_SHARDS - 1;
	/* opaque mask so the verifier sees the bound on the register that is
	 * actually used for indexing (clang otherwise checks a copy) */
	asm volatile("%0 &= 0xff" : "+r"(cpu));
	return cpu;
}

#define SHARD_ADD(cpu, lval, v)						\
	do {								\
		if ((cpu) < NR_SHARDS - 1)				\
			(lval) += (v);					\
		else							\
			__sync_fetch_and_add(&(lval), (v));		\
	} while (0)

/*
 * [S3] Per-task "start timestamp" slot, replacing HASH(tid -> u64):
 * one task-local-storage lookup instead of hash update + lookup + delete
 * (each taking a bucket spinlock). A zero value means "no pending entry".
 */
#define DEFINE_TASK_TS_MAP(name)					\
	struct {							\
		__uint(type, BPF_MAP_TYPE_TASK_STORAGE);		\
		__uint(map_flags, BPF_F_NO_PREALLOC);			\
		__type(key, int);					\
		__type(value, __u64);					\
	} name SEC(".maps")

static __always_inline __u64 *task_ts_get(void *map, bool create)
{
	return bpf_task_storage_get(map, bpf_get_current_task_btf(), 0,
				    create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
}

static __always_inline __u64 log2_u64(__u64 v)
{
	/* branch-light integer log2 (same result as bits.bpf.h log2l) */
	__u64 r = 0, s;

	s = (v > 0xFFFFFFFFULL) << 5; v >>= s; r |= s;
	s = (v > 0xFFFF) << 4; v >>= s; r |= s;
	s = (v > 0xFF) << 3; v >>= s; r |= s;
	s = (v > 0xF) << 2; v >>= s; r |= s;
	s = (v > 0x3) << 1; v >>= s; r |= s;
	r |= (v >> 1);
	return r;
}

/* task->__state (>= 5.14) or task->state, as a plain BTF load. Only for
 * BTF-typed task pointers (tp_btf / fentry args, bpf_get_current_task_btf). */
struct task_struct___o_opt {
	volatile long int state;
} __attribute__((preserve_access_index));

struct task_struct___x_opt {
	unsigned int __state;
} __attribute__((preserve_access_index));

static __always_inline __s64 task_state_btf(void *task)
{
	struct task_struct___x_opt *t = task;

	if (bpf_core_field_exists(t->__state))
		return t->__state;
	return ((struct task_struct___o_opt *)task)->state;
}

#ifdef __CORE_FIXES_BPF_H
/* get_disk() for BTF-typed request pointers: plain loads, no probe reads */
static __always_inline struct gendisk *get_disk_btf(void *request)
{
	struct request___x *r = request;

	if (bpf_core_field_exists(r->rq_disk))
		return r->rq_disk;
	return r->q->disk;
}

#define OPT_MKDEV(ma, mi)	(((ma) << 20) | (mi))

static __always_inline __u32 disk_dev_btf(struct gendisk *disk)
{
	return disk ? OPT_MKDEV(disk->major, disk->first_minor) : 0;
}
#endif

#endif
