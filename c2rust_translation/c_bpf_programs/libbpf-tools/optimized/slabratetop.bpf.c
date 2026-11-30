/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2022 Rong Tao */
/*
 * Aggressively optimized slabratetop. Program/map names unchanged.
 *
 *  [X3+L1] kmem_cache_alloc is hooked with fentry instead of kprobe, and
 *       cachep->name / cachep->size are plain BTF loads instead of two
 *       bpf_probe_read_kernel() calls. (kmem_cache_alloc_noprof, which only
 *       exists on >= 6.10, keeps the kprobe + CO-RE reads.)
 *  [L4] the pid filter runs before anything is read.
 *  [S1] slab_entries is a PERCPU_HASH: every CPU allocating from the same
 *       cache used to write the same value's cache line (non-atomically, so
 *       the original also lost updates). Userspace sums count/size over CPUs
 *       and takes the name from any CPU whose copy has it.
 *  [L6] miss path: one NOEXIST insert of a fully built value (name + first
 *       sample) instead of update(zero) + lookup + probe_read into the map.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES	10240
#define CACHE_NAME_SIZE 32

struct slabrate_info {
	char name[CACHE_NAME_SIZE];
	__u64 count;
	__u64 size;
};

const volatile pid_t target_pid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, char *);
	__type(value, struct slabrate_info);
} slab_entries SEC(".maps");

static __always_inline int account(const char *name, __u64 size)
{
	struct slabrate_info *v = bpf_map_lookup_elem(&slab_entries, &name);

	if (v) {
		v->count++;
		v->size += size;
		return 0;
	}
	struct slabrate_info init = { .count = 1, .size = size };

	bpf_probe_read_kernel(init.name, sizeof(init.name), name);
	if (!bpf_map_update_elem(&slab_entries, &name, &init, BPF_NOEXIST))
		return 0;
	v = bpf_map_lookup_elem(&slab_entries, &name);
	if (v) {
		v->count++;
		v->size += size;
	}
	return 0;
}

SEC("fentry/kmem_cache_alloc")
int BPF_PROG(kmem_cache_alloc, struct kmem_cache *cachep)
{
	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	return account(cachep->name, cachep->size);
}

SEC("kprobe/kmem_cache_alloc_noprof")
int BPF_KPROBE(kmem_cache_alloc_noprof, struct kmem_cache *cachep)
{
	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	return account(BPF_CORE_READ(cachep, name), BPF_CORE_READ(cachep, size));
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
