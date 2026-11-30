// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Anton Protopopov
//
// Based on tcpconnect(8) from BCC by Brendan Gregg
//
// Aggressively optimized tcpconnect. Program/map names and event layout
// unchanged.
//
//  [X1] kprobe + kretprobe (with a tid -> sk HASH in between) are fused into
//       one fexit program per family, which sees both the sk argument and
//       the return value: no `sockets` update/lookup/delete per connect().
//       The entry program names are kept as no-op fentry programs so the
//       program set is unchanged (userspace may simply not attach them).
//  [L1] fexit: ports and addresses are plain loads off the BTF sock.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, written in place (zeroed first
//       like the original's `event = {}`: the v4 union tails are zero).
//       Userspace must use ring_buffer__new().
//  [L6] count mode: lookup, then one NOEXIST insert of 1 on a miss.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define MAX_ENTRIES 8192
#define MAX_PORTS 64
#define TASK_COMM_LEN 16

struct ipv4_flow_key {
	__u32 saddr;
	__u32 daddr;
	__u16 sport;
	__u16 dport;
};

struct ipv6_flow_key {
	__u8 saddr[16];
	__u8 daddr[16];
	__u16 sport;
	__u16 dport;
};

struct event {
	union {
		__u32 saddr_v4;
		__u8 saddr_v6[16];
	};
	union {
		__u32 daddr_v4;
		__u8 daddr_v6[16];
	};
	char task[TASK_COMM_LEN];
	__u64 ts_us;
	__u32 af; // AF_INET or AF_INET6
	__u32 pid;
	__u32 uid;
	__u16 sport;
	__u16 dport;
};

const volatile int filter_ports[MAX_PORTS];
const volatile int filter_ports_len = 0;
const volatile uid_t filter_uid = -1;
const volatile pid_t filter_pid = 0;
const volatile bool do_count = 0;
const volatile bool source_port = 0;

#define AF_INET		2
#define AF_INET6	10

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct ipv4_flow_key);
	__type(value, u64);
} ipv4_count SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct ipv6_flow_key);
	__type(value, u64);
} ipv6_count SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool filter_port(__u16 port)
{
	int i;

	if (filter_ports_len == 0)
		return false;
	for (i = 0; i < filter_ports_len && i < MAX_PORTS; i++) {
		if (port == filter_ports[i])
			return false;
	}
	return true;
}

static __always_inline void bump(void *map, void *key)
{
	static const __u64 one = 1;
	__u64 *val = bpf_map_lookup_elem(map, key);

	if (val) {
		__atomic_add_fetch(val, 1, __ATOMIC_RELAXED);
		return;
	}
	if (!bpf_map_update_elem(map, key, &one, BPF_NOEXIST))
		return;
	val = bpf_map_lookup_elem(map, key);
	if (val)
		__atomic_add_fetch(val, 1, __ATOMIC_RELAXED);
}

static __always_inline int connect_done(struct sock *sk, int ret, int ip_ver)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = pid_tgid >> 32;
	__u16 sport = 0, dport;
	__u32 uid;

	/* entry-side filters of the original, evaluated at exit (same task) */
	if (filter_pid && pid != filter_pid)
		return 0;
	uid = bpf_get_current_uid_gid();
	if (filter_uid != (uid_t) -1 && uid != filter_uid)
		return 0;
	if (ret)
		return 0;

	if (source_port)
		sport = sk->__sk_common.skc_num;
	dport = sk->__sk_common.skc_dport;
	if (filter_port(dport))
		return 0;

	if (do_count) {
		if (ip_ver == 4) {
			struct ipv4_flow_key key = {
				.saddr = sk->__sk_common.skc_rcv_saddr,
				.daddr = sk->__sk_common.skc_daddr,
				.sport = sport, .dport = dport,
			};
			bump(&ipv4_count, &key);
		} else {
			struct ipv6_flow_key key = { .sport = sport, .dport = dport };

			__builtin_memcpy(key.saddr, &sk->__sk_common.skc_v6_rcv_saddr, 16);
			__builtin_memcpy(key.daddr, &sk->__sk_common.skc_v6_daddr, 16);
			bump(&ipv6_count, &key);
		}
		return 0;
	}

	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	e->af = ip_ver == 4 ? AF_INET : AF_INET6;
	e->pid = pid;
	e->uid = uid;
	e->ts_us = bpf_ktime_get_ns() / 1000;
	if (ip_ver == 4) {
		e->saddr_v4 = sk->__sk_common.skc_rcv_saddr;
		e->daddr_v4 = sk->__sk_common.skc_daddr;
	} else {
		__builtin_memcpy(e->saddr_v6, &sk->__sk_common.skc_v6_rcv_saddr, 16);
		__builtin_memcpy(e->daddr_v6, &sk->__sk_common.skc_v6_daddr, 16);
	}
	e->sport = sport;
	e->dport = dport;
	bpf_get_current_comm(e->task, sizeof(e->task));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(tcp_v4_connect, struct sock *sk)
{
	return 0;	/* work happens in the fexit */
}

SEC("fexit/tcp_v4_connect")
int BPF_PROG(tcp_v4_connect_ret, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
{
	return connect_done(sk, ret, 4);
}

SEC("fentry/tcp_v6_connect")
int BPF_PROG(tcp_v6_connect, struct sock *sk)
{
	return 0;
}

SEC("fexit/tcp_v6_connect")
int BPF_PROG(tcp_v6_connect_ret, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
{
	return connect_done(sk, ret, 6);
}

char LICENSE[] SEC("license") = "GPL";
