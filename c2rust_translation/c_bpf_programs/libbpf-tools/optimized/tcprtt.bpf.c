// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2021 Wenbo Zhang
//
// Aggressively optimized tcprtt. Program/map names unchanged.
//
//  [L1] fentry: the socket is reached as a BTF tcp_sock via
//       bpf_skc_to_tcp_sock() (one cheap helper), after which family,
//       ports, addresses and srtt_us are plain loads instead of up to 6
//       bpf_probe_read_kernel() per received segment.
//  [C1+S2+S1] default mode (no laddr/raddr histogram: the key is the
//       constant {0}) goes to a per-CPU sharded .bss histogram
//       hist_all[cpu] (128-byte rows) with plain adds; userspace sums over
//       CPUs. Keyed modes still use `hists` (NOEXIST insert on a miss).
//  The kprobe fallback keeps the original CO-RE probe reads.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "bits.bpf.h"
#include "maps.bpf.h"
#include "opt_common.bpf.h"

#define MAX_SLOTS	27
#define IPV6_LEN	16

struct hist {
	__u64 latency;
	__u64 cnt;
	__u32 slots[MAX_SLOTS];
};

struct hist_key {
	__u16 family;
	__u8 addr[IPV6_LEN];
};

/* Taken from kernel include/linux/socket.h. */
#define AF_INET		2	/* IP version 4 */
#define AF_INET6	10	/* IP version 6 */


const volatile bool targ_laddr_hist = false;
const volatile bool targ_raddr_hist = false;
const volatile bool targ_show_ext = false;
const volatile __u16 targ_sport = 0;
const volatile __u16 targ_dport = 0;
const volatile __u32 targ_saddr = 0;
const volatile __u32 targ_daddr = 0;
const volatile __u8 targ_saddr_v6[IPV6_LEN] = {};
const volatile __u8 targ_daddr_v6[IPV6_LEN] = {};
const volatile bool targ_ms = false;

#define MAX_ENTRIES	10240

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct hist_key);
	__type(value, struct hist);
} hists SEC(".maps");

static struct hist zero;

/*
 * We cannot use the following:
 * __builtin_memcmp(targ_*addr_v6, *, sizeof(targ_*addr_v6));
 * Indeed, by using the builtin, we would discard the volatile qualifier of
 * targ_*addr_v6, so the compiler would optimize it and replaces the call
 * with 0.
 * So, using the volatile qualifier ensures this function is called at runtime.
 */
static bool inline ipv6_is_not_zero(const volatile __u8 addr[IPV6_LEN])
{
	for (int i = 0; i < IPV6_LEN; i++)
		if (addr[i])
			return true;
	return false;
}

static bool inline ipv6_are_different(const volatile __u8 a[IPV6_LEN], const __u8 b[IPV6_LEN])
{
	for (int i = 0; i < IPV6_LEN; i++)
		if (a[i] != b[i])
			return true;
	return false;
}

struct hist_row {
	__u64 latency;
	__u64 cnt;
	__u32 slots[28];
};

struct hist_row hist_all[NR_SHARDS] __attribute__((aligned(64))) = {};

static __always_inline void account(struct hist_key *key, u32 srtt)
{
	struct hist *histp;
	u64 slot;

	if (targ_ms)
		srtt /= 1000U;
	slot = log2_u64(srtt);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;
	if (!targ_laddr_hist && !targ_raddr_hist) {
		u64 c = shard_id();

		SHARD_ADD(c, hist_all[c].slots[slot], 1);
		if (targ_show_ext) {
			SHARD_ADD(c, hist_all[c].latency, srtt);
			SHARD_ADD(c, hist_all[c].cnt, 1);
		}
		return;
	}
	histp = bpf_map_lookup_or_try_init(&hists, key, &zero);
	if (!histp)
		return;
	__sync_fetch_and_add(&histp->slots[slot], 1);
	if (targ_show_ext) {
		__sync_fetch_and_add(&histp->latency, srtt);
		__sync_fetch_and_add(&histp->cnt, 1);
	}
}

static __always_inline bool ipv6_differs(const volatile __u8 a[IPV6_LEN], const struct in6_addr *b)
{
	__u8 tmp[IPV6_LEN];

	__builtin_memcpy(tmp, b, IPV6_LEN);
	for (int i = 0; i < IPV6_LEN; i++)
		if (a[i] != tmp[i])
			return true;
	return false;
}

static __always_inline int rcv_btf(struct sock *sk)
{
	struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
	struct inet_sock *inet;
	struct hist_key key = {};

	if (!tp)
		return 0;
	inet = &tp->inet_conn.icsk_inet;
	if (targ_sport && targ_sport != inet->inet_sport)
		return 0;
	if (targ_dport && targ_dport != sk->__sk_common.skc_dport)
		return 0;
	key.family = sk->__sk_common.skc_family;
	switch (key.family) {
	case AF_INET:
		if (ipv6_is_not_zero(targ_saddr_v6) || ipv6_is_not_zero(targ_daddr_v6))
			return 0;
		if (targ_saddr && targ_saddr != inet->inet_saddr)
			return 0;
		if (targ_daddr && targ_daddr != sk->__sk_common.skc_daddr)
			return 0;
		break;
	case AF_INET6:
		if (targ_saddr || targ_daddr)
			return 0;
		if (ipv6_is_not_zero(targ_saddr_v6) &&
		    ipv6_differs(targ_saddr_v6, &inet->pinet6->saddr))
			return 0;
		if (ipv6_is_not_zero(targ_daddr_v6) &&
		    ipv6_differs(targ_daddr_v6, &sk->__sk_common.skc_v6_daddr))
			return 0;
		break;
	default:
		return 0;
	}
	if (targ_laddr_hist) {
		if (key.family == AF_INET6)
			__builtin_memcpy(key.addr, &inet->pinet6->saddr, IPV6_LEN);
		else
			__builtin_memcpy(key.addr, &inet->inet_saddr, 4);
	} else if (targ_raddr_hist) {
		if (key.family == AF_INET6)
			__builtin_memcpy(key.addr, &sk->__sk_common.skc_v6_daddr, IPV6_LEN);
		else
			__builtin_memcpy(key.addr, &sk->__sk_common.skc_daddr, 4);
	} else {
		key.family = 0;
	}
	account(&key, tp->srtt_us >> 3);
	return 0;
}

static __always_inline int handle_tcp_rcv_established(struct sock *sk)
{
	const struct inet_sock *inet = (struct inet_sock *)(sk);
	struct tcp_sock *ts;
	struct hist *histp;
	struct hist_key key = {};
	u64 slot;
	u32 srtt;

	if (targ_sport && targ_sport != BPF_CORE_READ(inet, inet_sport))
		return 0;
	if (targ_dport && targ_dport != BPF_CORE_READ(sk, __sk_common.skc_dport))
		return 0;

	key.family = BPF_CORE_READ(sk, __sk_common.skc_family);
	switch (key.family) {
	case AF_INET:
		/* If we set any of IPv6 address, we do not care about IPv4 ones. */
		if (ipv6_is_not_zero(targ_saddr_v6) || ipv6_is_not_zero(targ_daddr_v6))
			return 0;

		if (targ_saddr && targ_saddr != BPF_CORE_READ(inet, inet_saddr))
			return 0;

		if (targ_daddr && targ_daddr != BPF_CORE_READ(sk, __sk_common.skc_daddr))
			return 0;

		break;
	case AF_INET6:
		/*
		 * Reciprocal of the above: if we set any of IPv4 address, we do not care
		 * about IPv6 ones.
		 */
		if (targ_saddr || targ_daddr)
			return 0;

		if (ipv6_is_not_zero(targ_saddr_v6)
			&& ipv6_are_different(targ_saddr_v6, BPF_CORE_READ(inet, pinet6, saddr.in6_u.u6_addr8)))
			return 0;

		if (ipv6_is_not_zero(targ_daddr_v6)
			&& ipv6_are_different(targ_daddr_v6, BPF_CORE_READ(sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8)))
			return 0;

		break;
	default:
		return 0;
	}

	if (targ_laddr_hist) {
		if (key.family == AF_INET6)
			bpf_probe_read_kernel(key.addr, sizeof(key.addr), BPF_CORE_READ(inet, pinet6, saddr.in6_u.u6_addr8));
		else
			bpf_probe_read_kernel(key.addr, sizeof(inet->inet_saddr), &inet->inet_saddr);
	} else if (targ_raddr_hist) {
		if (key.family == AF_INET6)
			bpf_probe_read_kernel(&key.addr, sizeof(key.addr), BPF_CORE_READ(sk, __sk_common.skc_v6_daddr.in6_u.u6_addr8));
		else
			bpf_probe_read_kernel(&key.addr, sizeof(inet->sk.__sk_common.skc_daddr), &inet->sk.__sk_common.skc_daddr);
	} else {
		key.family = 0;
	}

	ts = (struct tcp_sock *)(sk);
	account(&key, BPF_CORE_READ(ts, srtt_us) >> 3);
	return 0;
}

SEC("fentry/tcp_rcv_established")
int BPF_PROG(tcp_rcv, struct sock *sk)
{
	return rcv_btf(sk);
}

SEC("kprobe/tcp_rcv_established")
int BPF_KPROBE(tcp_rcv_kprobe, struct sock *sk)
{
	return handle_tcp_rcv_established(sk);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";