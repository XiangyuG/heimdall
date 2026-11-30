// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021 Wenbo Zhang
//
// Aggressively optimized cachestat. Program names unchanged.
//
//  [S1] total/misses/mbd are sharded per CPU: one 64-byte row per CPU in
//       .bss, plain adds instead of LOCK XADD on three globals that every
//       CPU hits on every page-cache access. Userspace sums
//       stats[0..nr_cpus-1].{total,misses,mbd}.
//  [L6] mark_buffer_dirty updates its two fields in one row access.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "opt_common.bpf.h"

struct cstat {
	__s64 total;	/* total cache accesses without counting dirties */
	__s64 misses;	/* total of add to lru because of read misses */
	__u64 mbd;	/* total of mark_buffer_dirty events */
	__u64 pad[5];
};

struct cstat stats[NR_SHARDS] __attribute__((aligned(64))) = {};

#define ADD(field, v)							\
	({ __u64 c = shard_id(); SHARD_ADD(c, stats[c].field, v); 0; })

static __always_inline int mbd_event(void)
{
	__u64 c = shard_id();

	SHARD_ADD(c, stats[c].total, -1);
	SHARD_ADD(c, stats[c].mbd, 1);
	return 0;
}

SEC("fentry/add_to_page_cache_lru")
int BPF_PROG(fentry_add_to_page_cache_lru) { return ADD(misses, 1); }

SEC("fentry/mark_page_accessed")
int BPF_PROG(fentry_mark_page_accessed) { return ADD(total, 1); }

SEC("fentry/account_page_dirtied")
int BPF_PROG(fentry_account_page_dirtied) { return ADD(misses, -1); }

SEC("fentry/mark_buffer_dirty")
int BPF_PROG(fentry_mark_buffer_dirty) { return mbd_event(); }

SEC("kprobe/add_to_page_cache_lru")
int BPF_KPROBE(kprobe_add_to_page_cache_lru) { return ADD(misses, 1); }

SEC("kprobe/mark_page_accessed")
int BPF_KPROBE(kprobe_mark_page_accessed) { return ADD(total, 1); }

SEC("kprobe/account_page_dirtied")
int BPF_KPROBE(kprobe_account_page_dirtied) { return ADD(misses, -1); }

SEC("kprobe/folio_account_dirtied")
int BPF_KPROBE(kprobe_folio_account_dirtied) { return ADD(misses, -1); }

SEC("kprobe/mark_buffer_dirty")
int BPF_KPROBE(kprobe_mark_buffer_dirty) { return mbd_event(); }

SEC("tracepoint/writeback/writeback_dirty_folio")
int tracepoint__writeback_dirty_folio(struct trace_event_raw_sys_enter *ctx) { return ADD(misses, -1); }

SEC("tracepoint/writeback/writeback_dirty_page")
int tracepoint__writeback_dirty_page(struct trace_event_raw_sys_enter *ctx) { return ADD(misses, -1); }

char LICENSE[] SEC("license") = "GPL";
