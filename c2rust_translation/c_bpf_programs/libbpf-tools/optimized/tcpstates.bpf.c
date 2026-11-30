// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2021 Hengqi Chen */
/*
 * Aggressively optimized tcpstates. Program name and event layout unchanged.
 *
 *  [X3] tracepoint/sock/inet_sock_set_state -> tp_btf/inet_sock_set_state:
 *       the socket arrives as a BTF pointer, so protocol, family, dport and
 *       the addresses are plain loads (only inet_sport, outside struct
 *       sock, is probe-read) and the socket can own storage.
 *  [S3] timestamps: HASH(sk) -> SK_STORAGE (lookup/update/delete of a
 *       hash keyed by the socket pointer -> one sk-local-storage access;
 *       storage dies with the socket). Kernel >= 5.11 (tracing sk_storage).
 *  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, event built in place.
 *       Userspace must use ring_buffer__new(). Kernel >= 5.8.
 *  [C4] IPv4: saddr/daddr carry the 4-byte address and zeros. The
 *       original copied 16 bytes starting at skc_rcv_saddr / skc_daddr, so
 *       the 12 bytes after the IPv4 address were neighbouring struct sock
 *       fields (hash, ports, ...); tcpstates only prints the first 4.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN	16

struct event {
	unsigned __int128 saddr;
	unsigned __int128 daddr;
	__u64 skaddr;
	__u64 ts_us;
	__u64 delta_us;
	__u32 pid;
	int oldstate;
	int newstate;
	__u16 family;
	__u16 sport;
	__u16 dport;
	char task[TASK_COMM_LEN];
};

#define MAX_ENTRIES	10240
#define AF_INET		2
#define AF_INET6	10

const volatile bool filter_by_sport = false;
const volatile bool filter_by_dport = false;
const volatile short target_family = 0;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u16);
	__type(value, __u16);
} sports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, __u16);
	__type(value, __u16);
} dports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} timestamps SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(handle_set_state, struct sock *sk, int oldstate, int newstate)
{
	struct inet_sock *inet = (struct inet_sock *)sk;
	__u16 family, sport, dport;
	__u64 *tsp, delta_us, ts;
	struct event *e;

	if (sk->sk_protocol != IPPROTO_TCP)
		return 0;
	family = sk->__sk_common.skc_family;
	if (target_family && target_family != family)
		return 0;
	/* inet_sport lies beyond struct sock: the verifier only allows plain
	 * loads inside the BTF type it tracks, so this one stays a probe read */
	sport = bpf_ntohs(BPF_CORE_READ(inet, inet_sport));
	if (filter_by_sport && !bpf_map_lookup_elem(&sports, &sport))
		return 0;
	dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (filter_by_dport && !bpf_map_lookup_elem(&dports, &dport))
		return 0;

	tsp = bpf_sk_storage_get(&timestamps, sk, 0,
				 newstate == TCP_CLOSE ? 0 : BPF_SK_STORAGE_GET_F_CREATE);
	ts = bpf_ktime_get_ns();
	delta_us = tsp && *tsp ? (ts - *tsp) / 1000 : 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		e->skaddr = (__u64)sk;
		e->ts_us = ts / 1000;
		e->delta_us = delta_us;
		e->pid = bpf_get_current_pid_tgid() >> 32;
		e->oldstate = oldstate;
		e->newstate = newstate;
		e->family = family;
		e->sport = sport;
		e->dport = dport;
		/* task[] + 6 bytes of tail padding were zero in the original */
		__builtin_memset(e->task, 0, sizeof(*e) - offsetof(struct event, task));
		bpf_get_current_comm(&e->task, sizeof(e->task));
		if (family == AF_INET) {
			e->saddr = sk->__sk_common.skc_rcv_saddr;
			e->daddr = sk->__sk_common.skc_daddr;
		} else {
			__builtin_memcpy(&e->saddr, &sk->__sk_common.skc_v6_rcv_saddr, 16);
			__builtin_memcpy(&e->daddr, &sk->__sk_common.skc_v6_daddr, 16);
		}
		bpf_ringbuf_submit(e, 0);
	}

	if (newstate == TCP_CLOSE) {
		if (tsp)
			bpf_sk_storage_delete(&timestamps, sk);
	} else if (tsp) {
		*tsp = ts;
	}
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
