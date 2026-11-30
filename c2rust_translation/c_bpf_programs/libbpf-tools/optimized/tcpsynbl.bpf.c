// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021 Yaqi Chen
//
// Aggressively optimized tcpsynbl. Program/map names unchanged.
//
//  [S1] hists is a PERCPU_HASH: every SYN on a listener with the same
//       max_backlog hit one shared value with LOCK XADD; now a CPU-local
//       plain add. Userspace sums slots over CPUs.
//  [L6] miss path: one NOEXIST insert of a value holding the first sample.
//  [L1] fentry: sk_max_ack_backlog / sk_ack_backlog are plain loads (the
//       kprobe fallback keeps the CO-RE probe reads).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "opt_common.bpf.h"

#define MAX_SLOTS 32

struct hist {
	__u32 slots[MAX_SLOTS];
};

#define MAX_ENTRIES 65536

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u64);
	__type(value, struct hist);
} hists SEC(".maps");

static __always_inline int account(u64 max_backlog, u64 backlog)
{
	struct hist *histp;
	u64 slot;

	slot = log2_u64(backlog);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	histp = bpf_map_lookup_elem(&hists, &max_backlog);
	if (histp) {
		histp->slots[slot]++;
		return 0;
	}
	struct hist init = {};

	init.slots[slot] = 1;
	if (!bpf_map_update_elem(&hists, &max_backlog, &init, BPF_NOEXIST))
		return 0;
	histp = bpf_map_lookup_elem(&hists, &max_backlog);
	if (histp)
		histp->slots[slot]++;
	return 0;
}

static __always_inline int do_entry(struct sock *sk)
{
	return account(BPF_CORE_READ(sk, sk_max_ack_backlog), BPF_CORE_READ(sk, sk_ack_backlog));
}

SEC("kprobe/tcp_v4_syn_recv_sock")
int BPF_KPROBE(tcp_v4_syn_recv_kprobe, struct sock *sk)
{
	return do_entry(sk);
}

SEC("kprobe/tcp_v6_syn_recv_sock")
int BPF_KPROBE(tcp_v6_syn_recv_kprobe, struct sock *sk)
{
	return do_entry(sk);
}

SEC("fentry/tcp_v4_syn_recv_sock")
int BPF_PROG(tcp_v4_syn_recv, struct sock *sk)
{
	return account(sk->sk_max_ack_backlog, sk->sk_ack_backlog);
}

SEC("fentry/tcp_v6_syn_recv_sock")
int BPF_PROG(tcp_v6_syn_recv, struct sock *sk)
{
	return account(sk->sk_max_ack_backlog, sk->sk_ack_backlog);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";