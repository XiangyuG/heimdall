// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2022 Hengqi Chen */
/*
 * Optimized tcplife. Same maps, same event layout, same observable output
 * as tcplife.bpf.c. Changes:
 *
 *  1. Tracepoint args are the program context, so fields are read with
 *     direct (CO-RE relocated) loads instead of BPF_CORE_READ, which emits a
 *     bpf_probe_read_kernel() helper call per field. The original issued up
 *     to ~8 such calls on every state transition (newstate alone up to 4x).
 *  2. newstate is loaded once and kept in a register.
 *  3. birth: on repeated "< TCP_FIN_WAIT1" transitions the timestamp is
 *     overwritten in place via lookup instead of a full map update
 *     (no bucket lock / element swap); update only when the key is new.
 *  4. comm is copied out of the idents map value with a plain memcpy (map
 *     values are directly addressable) instead of bpf_probe_read_kernel().
 *  5. IPv4 saddr/daddr are copied straight out of the context, no helper
 *     calls (IPv6 keeps bpf_probe_read_kernel, see below).
 *  6. Stack structs are only zeroed where padding actually reaches a helper
 *     (the perf event); ident is fully written before use.
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_PORTS	1024
#define TASK_COMM_LEN	16

struct ident {
	__u32 pid;
	char comm[TASK_COMM_LEN];
};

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

#define MAX_ENTRIES	10240
#define AF_INET		2
#define AF_INET6	10

const volatile bool filter_sport = false;
const volatile bool filter_dport = false;
const volatile __u16 target_sports[MAX_PORTS] = {};
const volatile __u16 target_dports[MAX_PORTS] = {};
const volatile pid_t target_pid = 0;
const volatile __u16 target_family = 0;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct sock *);
	__type(value, __u64);
} birth SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct sock *);
	__type(value, struct ident);
} idents SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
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

SEC("tracepoint/sock/inet_sock_set_state")
int inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *args)
{
	__u64 ts, *start;
	struct ident ident, *identp;
	__u16 sport, dport, family;
	struct sock *sk;
	int newstate;
	__u32 pid;

	if (args->protocol != IPPROTO_TCP)
		return 0;

	family = args->family;
	if (target_family && family != target_family)
		return 0;

	sport = args->sport;
	if (filter_sport && !port_allowed(target_sports, sport))
		return 0;

	dport = args->dport;
	if (filter_dport && !port_allowed(target_dports, dport))
		return 0;

	sk = (struct sock *)args->skaddr;
	newstate = args->newstate;

	if (newstate < TCP_FIN_WAIT1) {
		ts = bpf_ktime_get_ns();
		start = bpf_map_lookup_elem(&birth, &sk);
		if (start)
			*start = ts;
		else
			bpf_map_update_elem(&birth, &sk, &ts, BPF_ANY);
	}

	if (newstate == TCP_SYN_SENT || newstate == TCP_LAST_ACK) {
		pid = bpf_get_current_pid_tgid() >> 32;
		if (target_pid && pid != target_pid)
			return 0;
		ident.pid = pid;
		bpf_get_current_comm(ident.comm, sizeof(ident.comm));
		bpf_map_update_elem(&idents, &sk, &ident, BPF_ANY);
	}

	if (newstate != TCP_CLOSE)
		return 0;

	start = bpf_map_lookup_elem(&birth, &sk);
	if (!start) {
		bpf_map_delete_elem(&idents, &sk);
		return 0;
	}

	{
		struct event event = {};
		struct tcp_sock *tp = (struct tcp_sock *)sk;

		ts = bpf_ktime_get_ns();

		identp = bpf_map_lookup_elem(&idents, &sk);
		pid = identp ? identp->pid : bpf_get_current_pid_tgid() >> 32;
		if (target_pid && pid != target_pid)
			goto cleanup;

		event.ts_us = ts / 1000;
		event.span_us = (ts - *start) / 1000;
		event.rx_b = BPF_CORE_READ(tp, bytes_received);
		event.tx_b = BPF_CORE_READ(tp, bytes_acked);
		event.pid = pid;
		event.sport = sport;
		event.dport = dport;
		event.family = family;
		if (identp)
			__builtin_memcpy(event.comm, identp->comm, sizeof(event.comm));
		else
			bpf_get_current_comm(event.comm, sizeof(event.comm));
		if (family == AF_INET) {
			__builtin_memcpy(&event.saddr, args->saddr, sizeof(args->saddr));
			__builtin_memcpy(&event.daddr, args->daddr, sizeof(args->daddr));
		} else {	/*  AF_INET6 */
			/* CO-RE-relocated 16-byte copies from ctx compile to
			 * modified-ctx-pointer loads, which the verifier rejects;
			 * this path runs once per connection, so keep the helper. */
			bpf_probe_read_kernel(&event.saddr, sizeof(args->saddr_v6), args->saddr_v6);
			bpf_probe_read_kernel(&event.daddr, sizeof(args->daddr_v6), args->daddr_v6);
		}
		bpf_perf_event_output(args, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
	}

cleanup:
	bpf_map_delete_elem(&birth, &sk);
	bpf_map_delete_elem(&idents, &sk);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
