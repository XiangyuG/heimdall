// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2022 Microsoft Corporation
//
// Based on tcptracer(8) from BCC by Kinvolk GmbH and
// tcpconnect(8) by Anton Protopopov
//
// Aggressively optimized tcptracer. Program/map names and event layout
// unchanged.
//
//  [X1] tcp_v{4,6}_connect kprobe + kretprobe (tid -> sk HASH in between)
//       are fused into one fexit each; the entry names remain as no-op
//       fentry programs.
//  [X3+L1] tcp_close / tcp_set_state / inet_csk_accept use fentry/fexit,
//       so family, state, netns, addresses and dport are plain loads (only
//       inet_sport, outside struct sock, is still probe-read).
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, built in place (zeroed first
//       like the original `event = {}`). Userspace: ring_buffer__new().
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define MAX_ENTRIES 8192
#define TASK_COMM_LEN 16

enum event_type {
	TCP_EVENT_TYPE_CONNECT,
	TCP_EVENT_TYPE_ACCEPT,
	TCP_EVENT_TYPE_CLOSE,
};

struct event {
	union {
		__u32 saddr_v4;
		unsigned __int128 saddr_v6;
	};
	union {
		__u32 daddr_v4;
		unsigned __int128 daddr_v6;
	};
	char task[TASK_COMM_LEN];
	__u64 ts_us;
	__u32 af; /* AF_INET or AF_INET6 */
	__u32 pid;
	__u32 uid;
	__u32 netns;
	__u16 dport;
	__u16 sport;
	__u8 type;
};

const volatile uid_t filter_uid = -1;
const volatile pid_t filter_pid = 0;

#define AF_INET		2
#define AF_INET6	10

struct tuple_key_t {
	union {
		__u32 saddr_v4;
		unsigned __int128 saddr_v6;
	};
	union {
		__u32 daddr_v4;
		unsigned __int128 daddr_v6;
	};
	u16 sport;
	u16 dport;
	u32 netns;
};

struct pid_comm_t {
	u64 pid;
	char comm[TASK_COMM_LEN];
	u32 uid;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct tuple_key_t);
	__type(value, struct pid_comm_t);
} tuplepid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline bool
fill_tuple(struct tuple_key_t *tuple, struct sock *sk, int family)
{
	tuple->netns = sk->__sk_common.skc_net.net->ns.inum;
	switch (family) {
	case AF_INET:
		tuple->saddr_v4 = sk->__sk_common.skc_rcv_saddr;
		if (tuple->saddr_v4 == 0)
			return false;
		tuple->daddr_v4 = sk->__sk_common.skc_daddr;
		if (tuple->daddr_v4 == 0)
			return false;
		break;
	case AF_INET6:
		__builtin_memcpy(&tuple->saddr_v6, &sk->__sk_common.skc_v6_rcv_saddr, 16);
		if (tuple->saddr_v6 == 0)
			return false;
		__builtin_memcpy(&tuple->daddr_v6, &sk->__sk_common.skc_v6_daddr, 16);
		if (tuple->daddr_v6 == 0)
			return false;
		break;
	default:
		return false;
	}
	tuple->dport = sk->__sk_common.skc_dport;
	if (tuple->dport == 0)
		return false;
	tuple->sport = BPF_CORE_READ((struct inet_sock *)sk, inet_sport);
	if (tuple->sport == 0)
		return false;
	return true;
}

static __always_inline void
fill_event(struct tuple_key_t *tuple, struct event *event, __u32 pid,
	   __u32 uid, __u16 family, __u8 type)
{
	event->ts_us = bpf_ktime_get_ns() / 1000;
	event->type = type;
	event->pid = pid;
	event->uid = uid;
	event->af = family;
	event->netns = tuple->netns;
	if (family == AF_INET) {
		event->saddr_v4 = tuple->saddr_v4;
		event->daddr_v4 = tuple->daddr_v4;
	} else {
		event->saddr_v6 = tuple->saddr_v6;
		event->daddr_v6 = tuple->daddr_v6;
	}
	event->sport = tuple->sport;
	event->dport = tuple->dport;
}

/* returns true if the event should be skipped */
static __always_inline bool filter_event(u16 family, __u32 uid, __u32 pid)
{
	if (family != AF_INET && family != AF_INET6)
		return true;
	if (filter_pid && pid != filter_pid)
		return true;
	if (filter_uid != (uid_t) -1 && uid != filter_uid)
		return true;
	return false;
}

static __always_inline struct event *new_event(void)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(struct event), 0);

	if (e)
		__builtin_memset(e, 0, sizeof(*e));
	return e;
}

static __always_inline int connect_done(struct sock *sk, int ret, __u16 family)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = pid_tgid >> 32;
	__u32 uid = bpf_get_current_uid_gid();
	struct tuple_key_t tuple = {};
	struct pid_comm_t pid_comm = {};

	if (filter_event(sk->__sk_common.skc_family, uid, pid))
		return 0;
	if (ret)
		return 0;
	if (!fill_tuple(&tuple, sk, family))
		return 0;
	pid_comm.pid = pid;
	pid_comm.uid = uid;
	bpf_get_current_comm(&pid_comm.comm, sizeof(pid_comm.comm));
	bpf_map_update_elem(&tuplepid, &tuple, &pid_comm, 0);
	return 0;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(tcp_v4_connect, struct sock *sk)
{
	return 0;
}

SEC("fexit/tcp_v4_connect")
int BPF_PROG(tcp_v4_connect_ret, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
{
	return connect_done(sk, ret, AF_INET);
}

SEC("fentry/tcp_v6_connect")
int BPF_PROG(tcp_v6_connect, struct sock *sk)
{
	return 0;
}

SEC("fexit/tcp_v6_connect")
int BPF_PROG(tcp_v6_connect_ret, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
{
	return connect_done(sk, ret, AF_INET6);
}

SEC("fentry/tcp_close")
int BPF_PROG(entry_trace_close, struct sock *sk)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = pid_tgid >> 32;
	__u32 uid = bpf_get_current_uid_gid();
	struct tuple_key_t tuple = {};
	u16 family = sk->__sk_common.skc_family;
	struct event *e;
	u8 oldstate;

	if (filter_event(family, uid, pid))
		return 0;
	oldstate = sk->__sk_common.skc_state;
	if (oldstate == TCP_SYN_SENT ||
	    oldstate == TCP_SYN_RECV ||
	    oldstate == TCP_NEW_SYN_RECV)
		return 0;
	if (!fill_tuple(&tuple, sk, family))
		return 0;
	e = new_event();
	if (!e)
		return 0;
	fill_event(&tuple, e, pid, uid, family, TCP_EVENT_TYPE_CLOSE);
	bpf_get_current_comm(&e->task, sizeof(e->task));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/tcp_set_state")
int BPF_PROG(enter_tcp_set_state, struct sock *sk, int state)
{
	struct tuple_key_t tuple = {};
	struct pid_comm_t *p;
	struct event *e;
	__u16 family;

	if (state != TCP_ESTABLISHED && state != TCP_CLOSE)
		goto end;
	family = sk->__sk_common.skc_family;
	if (!fill_tuple(&tuple, sk, family))
		goto end;
	if (state == TCP_CLOSE)
		goto end;
	p = bpf_map_lookup_elem(&tuplepid, &tuple);
	if (!p)
		return 0; /* missed entry */
	e = new_event();
	if (e) {
		fill_event(&tuple, e, p->pid, p->uid, family, TCP_EVENT_TYPE_CONNECT);
		__builtin_memcpy(&e->task, p->comm, sizeof(e->task));
		bpf_ringbuf_submit(e, 0);
	}
end:
	bpf_map_delete_elem(&tuplepid, &tuple);
	return 0;
}

SEC("fexit/inet_csk_accept")
int BPF_PROG(exit_inet_csk_accept, struct sock *lsk, int flags, int *err, bool kern,
	     struct sock *sk)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 pid = pid_tgid >> 32;
	__u32 uid = bpf_get_current_uid_gid();
	struct tuple_key_t t = {};
	struct event *e;
	__u16 family;

	if (!sk)
		return 0;
	family = sk->__sk_common.skc_family;
	if (filter_event(family, uid, pid))
		return 0;
	fill_tuple(&t, sk, family);
	t.sport = bpf_ntohs(sk->__sk_common.skc_num);
	if (t.saddr_v6 == 0 || t.daddr_v6 == 0 || t.dport == 0 || t.sport == 0)
		return 0;
	e = new_event();
	if (!e)
		return 0;
	fill_event(&t, e, pid, uid, family, TCP_EVENT_TYPE_ACCEPT);
	bpf_get_current_comm(&e->task, sizeof(e->task));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
