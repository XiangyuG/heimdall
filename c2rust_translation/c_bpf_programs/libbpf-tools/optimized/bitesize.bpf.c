// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized bitesize. Program/map names unchanged.
//
//  [S1] hists is a PERCPU_HASH: processes with the same comm issuing I/O
//       from different CPUs no longer bounce one value's cache line with
//       LOCK XADD; plain adds on the CPU-local copy. Userspace sums slots
//       over CPUs.
//  [L1] tp_btf: disk major/first_minor are plain loads (filter_dev only).
//  [L6] miss path: one NOEXIST insert of a value holding the first sample.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define TASK_COMM_LEN	16
#define DISK_NAME_LEN	32
#define MAX_SLOTS	20

struct hist_key {
	char comm[TASK_COMM_LEN];
};

struct hist {
	__u32 slots[MAX_SLOTS];
};

const volatile char targ_comm[TASK_COMM_LEN] = {};
const volatile bool filter_dev = false;
const volatile __u32 targ_dev = 0;

extern __u32 LINUX_KERNEL_VERSION __kconfig;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 10240);
	__type(key, struct hist_key);
	__type(value, struct hist);
} hists SEC(".maps");

static __always_inline bool comm_allowed(const char *comm)
{
	int i;

	for (i = 0; i < TASK_COMM_LEN && targ_comm[i] != '\0'; i++) {
		if (comm[i] != targ_comm[i])
			return false;
	}
	return true;
}

static __always_inline int trace_rq_issue(struct request *rq)
{
	struct hist_key hkey;
	struct hist *histp;
	u64 slot;

	if (filter_dev && targ_dev != disk_dev_btf(get_disk_btf(rq)))
		return 0;
	bpf_get_current_comm(&hkey.comm, sizeof(hkey.comm));
	if (!comm_allowed(hkey.comm))
		return 0;
	slot = log2_u64(rq->__data_len / 1024);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	histp = bpf_map_lookup_elem(&hists, &hkey);
	if (histp) {
		histp->slots[slot]++;
		return 0;
	}
	struct hist init = {};

	init.slots[slot] = 1;
	if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
		return 0;
	histp = bpf_map_lookup_elem(&hists, &hkey);
	if (histp)
		histp->slots[slot]++;
	return 0;
}

SEC("tp_btf/block_rq_issue")
int BPF_PROG(block_rq_issue)
{
	if (LINUX_KERNEL_VERSION >= KERNEL_VERSION(5, 10, 137))
		return trace_rq_issue((void *)ctx[0]);
	else
		return trace_rq_issue((void *)ctx[1]);
}

char LICENSE[] SEC("license") = "GPL";
