// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021 Yaqi Chen
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
/* Unused bpf_endian.h include omitted in both standalone build copies. */
/* Inlined runtime-testing/include/bits.bpf.h for an independent case. */
/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
#ifndef __BITS_BPF_H
#define __BITS_BPF_H

#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#define WRITE_ONCE(x, val) ((*(volatile typeof(x) *)&(x)) = val)

static __always_inline u64 log2(u32 v)
{
    unsigned long long __ebpf_log_v = v;
    unsigned long long __ebpf_log_s = (((__ebpf_log_v >> 32) + 0xffffffffULL) >> 32) << 5;
    unsigned long long __ebpf_log_r = __ebpf_log_s;
    __ebpf_log_v >>= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffff0000ULL) >> 32) << 4;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffffff00ULL) >> 32) << 3;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffff0ULL) >> 32) << 2;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffffcULL) >> 32) << 1;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    return __ebpf_log_r | (__ebpf_log_v >> 1);
}

static __always_inline u64 log2l(u64 v)
{
    unsigned long long __ebpf_log_v = v;
    unsigned long long __ebpf_log_s = (((__ebpf_log_v >> 32) + 0xffffffffULL) >> 32) << 5;
    unsigned long long __ebpf_log_r = __ebpf_log_s;
    __ebpf_log_v >>= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffff0000ULL) >> 32) << 4;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xffffff00ULL) >> 32) << 3;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffff0ULL) >> 32) << 2;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    __ebpf_log_s = ((__ebpf_log_v + 0xfffffffcULL) >> 32) << 1;
    __ebpf_log_v >>= __ebpf_log_s; __ebpf_log_r |= __ebpf_log_s;
    return __ebpf_log_r | (__ebpf_log_v >> 1);
}

#endif /* __BITS_BPF_H */

#include "maps.bpf.h"

#define MAX_SLOTS 32

struct hist {
	__u32 slots[MAX_SLOTS];
};

#define MAX_ENTRIES 65536

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u64);
	__type(value, struct hist);
} hists SEC(".maps");

static struct hist zero;

static int do_entry(struct sock *sk)
{
	u64 max_backlog, backlog, slot;
	struct hist *histp;

	max_backlog = BPF_CORE_READ(sk, sk_max_ack_backlog);
	backlog = BPF_CORE_READ(sk, sk_ack_backlog);
	histp = bpf_map_lookup_or_try_init(&hists, &max_backlog, &zero);
	if (!histp)
		return 0;

	slot = log2l(backlog);
	slot = ({ unsigned long long __ebpf_opt_3_0 = (({ unsigned long long __ebpf_opt_2_0 = (unsigned long long)(({ unsigned long long __ebpf_opt_1_0 = ((unsigned long long)((unsigned long long)(slot))); unsigned long long __ebpf_opt_1_1 = ((unsigned long long)((unsigned long long)(MAX_SLOTS))); (int)((((~__ebpf_opt_1_0 & __ebpf_opt_1_1) | (~(__ebpf_opt_1_0 ^ __ebpf_opt_1_1) & (__ebpf_opt_1_0 - __ebpf_opt_1_1))) >> 63) ^ 1ULL); })); (int)((__ebpf_opt_2_0 | (0ULL - __ebpf_opt_2_0)) >> 63); })); unsigned long long __ebpf_opt_3_1 = (MAX_SLOTS - 1); unsigned long long __ebpf_opt_3_2 = (slot); unsigned long long __ebpf_opt_3_3 = 0ULL - __ebpf_opt_3_0; (unsigned long long)(__ebpf_opt_3_2 ^ ((__ebpf_opt_3_1 ^ __ebpf_opt_3_2) & __ebpf_opt_3_3)); });
	__sync_fetch_and_add(&histp->slots[slot], 1);
	return 0;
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
	return do_entry(sk);
}

SEC("fentry/tcp_v6_syn_recv_sock")
int BPF_PROG(tcp_v6_syn_recv, struct sock *sk)
{
	return do_entry(sk);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";