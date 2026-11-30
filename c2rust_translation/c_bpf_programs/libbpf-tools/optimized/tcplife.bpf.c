// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2022 Hengqi Chen */
/*
 * Aggressively optimized tcplife (builds on ../tcplife_op.bpf.c).
 * Program name and event layout unchanged.
 *
 *  [X3] tracepoint/sock/inet_sock_set_state -> tp_btf: the socket is a BTF
 *       pointer, so family/dport/daddr/v6 addresses are plain loads and the
 *       socket can own storage. sport and the IPv4 saddr (inet_sock fields,
 *       outside struct sock) are probe-read; rx/tx bytes come through
 *       bpf_skc_to_tcp_sock() + plain loads.
 *  [S3+S2] birth and idents (both keyed by sk, both deleted at TCP_CLOSE)
 *       become ONE sk-local-storage value {ts, pid, comm, flags}: one
 *       storage access per state change instead of up to 2 lookups +
 *       2 updates + 2 deletes. Kernel >= 5.11. Both maps are BPF-private.
 *  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, built in place (zeroed first,
 *       matching the original `event = {}` incl. 6 bytes of padding).
 *       Userspace must use ring_buffer__new().
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define MAX_PORTS	1024
#define TASK_COMM_LEN	16

struct event {
	unsigned __int128 saddr;
	unsigned __int128 daddr;
	__u64 ts_us;
	__u64 span_us;
	__u64 rx_b;
	__u64 tx_b;
	__u32 pid;
	__u16 sport;
	__u16 dport;
	__u16 family;
	char comm[TASK_COMM_LEN];
};

#define AF_INET		2
#define AF_INET6	10

const volatile bool filter_sport = false;
const volatile bool filter_dport = false;
const volatile __u16 target_sports[MAX_PORTS] = {};
const volatile __u16 target_dports[MAX_PORTS] = {};
const volatile pid_t target_pid = 0;
const volatile __u16 target_family = 0;

#define HAS_BIRTH	1
#define HAS_IDENT	2

struct sklife {
	__u64 birth;		/* was map `birth` */
	__u32 pid;		/* was map `idents` */
	__u32 flags;
	char comm[TASK_COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct sklife);
} birth SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool port_allowed(const volatile __u16 *ports, __u16 port)
{
	int i;

	for (i = 0; i < MAX_PORTS; i++) {
		if (!ports[i])
			return false;
		if (port == ports[i])
			return true;
	}
	return false;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(inet_sock_set_state, struct sock *sk, int oldstate, int newstate)
{
	struct inet_sock *inet = (struct inet_sock *)sk;
	__u16 sport, dport, family;
	struct sklife *s;
	struct event *e;
	__u64 ts;
	__u32 pid;

	if (sk->sk_protocol != IPPROTO_TCP)
		return 0;
	family = sk->__sk_common.skc_family;
	if (target_family && family != target_family)
		return 0;
	sport = bpf_ntohs(BPF_CORE_READ(inet, inet_sport));
	if (filter_sport && !port_allowed(target_sports, sport))
		return 0;
	dport = bpf_ntohs(sk->__sk_common.skc_dport);
	if (filter_dport && !port_allowed(target_dports, dport))
		return 0;

	if (newstate < TCP_FIN_WAIT1 || newstate == TCP_LAST_ACK) {
		s = bpf_sk_storage_get(&birth, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
		if (!s)
			return 0;
		if (newstate < TCP_FIN_WAIT1) {
			s->birth = bpf_ktime_get_ns();
			s->flags |= HAS_BIRTH;
		}
		if (newstate == TCP_SYN_SENT || newstate == TCP_LAST_ACK) {
			pid = bpf_get_current_pid_tgid() >> 32;
			if (target_pid && pid != target_pid)
				return 0;
			s->pid = pid;
			bpf_get_current_comm(s->comm, sizeof(s->comm));
			s->flags |= HAS_IDENT;
		}
		return 0;	/* none of these states is TCP_CLOSE */
	}
	if (newstate != TCP_CLOSE)
		return 0;

	s = bpf_sk_storage_get(&birth, sk, 0, 0);
	if (!s)
		return 0;
	if (!(s->flags & HAS_BIRTH))
		goto cleanup;

	ts = bpf_ktime_get_ns();
	pid = s->flags & HAS_IDENT ? s->pid : bpf_get_current_pid_tgid() >> 32;
	if (target_pid && pid != target_pid)
		goto cleanup;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		goto cleanup;
	__builtin_memset(e, 0, sizeof(*e));
	{
		struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);

		if (tp) {
			e->rx_b = tp->bytes_received;
			e->tx_b = tp->bytes_acked;
		}
	}
	e->ts_us = ts / 1000;
	e->span_us = (ts - s->birth) / 1000;
	e->pid = pid;
	e->sport = sport;
	e->dport = dport;
	e->family = family;
	if (s->flags & HAS_IDENT)
		__builtin_memcpy(e->comm, s->comm, sizeof(e->comm));
	else
		bpf_get_current_comm(e->comm, sizeof(e->comm));
	if (family == AF_INET) {
		e->saddr = BPF_CORE_READ(inet, inet_saddr);
		e->daddr = sk->__sk_common.skc_daddr;
	} else {
		__builtin_memcpy(&e->saddr, &sk->__sk_common.skc_v6_rcv_saddr, 16);
		__builtin_memcpy(&e->daddr, &sk->__sk_common.skc_v6_daddr, 16);
	}
	bpf_ringbuf_submit(e, 0);
cleanup:
	bpf_sk_storage_delete(&birth, sk);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
