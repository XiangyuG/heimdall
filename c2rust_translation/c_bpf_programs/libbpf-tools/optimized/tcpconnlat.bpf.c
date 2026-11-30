// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized tcpconnlat. Program names and event layout
// unchanged.
//
//  [L1] fentry programs: skc_state (checked on EVERY tcp_rcv_state_process
//       call, almost always != SYN_SENT), ports, family and addresses are
//       plain loads instead of bpf_probe_read_kernel().
//  [S3] fentry path: start HASH(sk) -> SK_STORAGE (kernel >= 5.11); a
//       consumed entry is marked with ts = 0 and the storage dies with the
//       socket, so the fentry path needs no tcp_destroy_sock cleanup.
//       The kprobe fallback keeps the HASH (`start_raw`), which
//       tcp_destroy_sock still cleans.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, built in place (zeroed first).
//       Userspace must use ring_buffer__new().
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN	16

struct event {
	union {
		__u32 saddr_v4;
		__u8 saddr_v6[16];
	};
	union {
		__u32 daddr_v4;
		__u8 daddr_v6[16];
	};
	char comm[TASK_COMM_LEN];
	__u64 delta_us;
	__u64 ts_us;
	__u32 tgid;
	int af;
	__u16 lport;
	__u16 dport;
};

#define AF_INET    2
#define AF_INET6   10

const volatile __u64 targ_min_us = 0;
const volatile pid_t targ_tgid = 0;

struct piddata {
	char comm[TASK_COMM_LEN];
	u64 ts;
	u32 tgid;
};

struct {
	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct piddata);
} start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct sock *);
	__type(value, struct piddata);
} start_raw SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __always_inline void fill_pid(struct piddata *p, u32 tgid)
{
	bpf_get_current_comm(&p->comm, sizeof(p->comm));
	p->ts = bpf_ktime_get_ns();
	p->tgid = tgid;
}

/* emit; `btf` selects plain loads (fentry) vs CO-RE probe reads (kprobe) */
static __always_inline void emit(struct sock *sk, struct piddata *p, u64 ts,
				 u64 delta_us, const bool btf)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);

	if (!e)
		return;
	__builtin_memset(e, 0, sizeof(*e));
	__builtin_memcpy(&e->comm, p->comm, sizeof(e->comm));
	e->delta_us = delta_us;
	e->ts_us = ts / 1000;
	e->tgid = p->tgid;
	if (btf) {
		e->lport = sk->__sk_common.skc_num;
		e->dport = sk->__sk_common.skc_dport;
		e->af = sk->__sk_common.skc_family;
		if (e->af == AF_INET) {
			e->saddr_v4 = sk->__sk_common.skc_rcv_saddr;
			e->daddr_v4 = sk->__sk_common.skc_daddr;
		} else {
			__builtin_memcpy(e->saddr_v6, &sk->__sk_common.skc_v6_rcv_saddr, 16);
			__builtin_memcpy(e->daddr_v6, &sk->__sk_common.skc_v6_daddr, 16);
		}
	} else {
		e->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
		e->dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
		e->af = BPF_CORE_READ(sk, __sk_common.skc_family);
		if (e->af == AF_INET) {
			e->saddr_v4 = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
			e->daddr_v4 = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		} else {
			BPF_CORE_READ_INTO(&e->saddr_v6, sk,
					   __sk_common.skc_v6_rcv_saddr.in6_u.u6_addr32);
			BPF_CORE_READ_INTO(&e->daddr_v6, sk,
					   __sk_common.skc_v6_daddr.in6_u.u6_addr32);
		}
	}
	bpf_ringbuf_submit(e, 0);
}

/* true if an event should be emitted */
static __always_inline bool check(struct piddata *p, u64 ts, u64 *delta_us)
{
	s64 delta = (s64)(ts - p->ts);

	if (delta < 0)
		return false;
	*delta_us = delta / 1000U;
	if (targ_min_us && *delta_us < targ_min_us)
		return false;
	return true;
}

/* ---------------- fentry (preferred) ---------------- */

static __always_inline int connect_btf(struct sock *sk)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct piddata *p;

	if (targ_tgid && targ_tgid != tgid)
		return 0;
	p = bpf_sk_storage_get(&start, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
	if (p)
		fill_pid(p, tgid);
	return 0;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(fentry_tcp_v4_connect, struct sock *sk)
{
	return connect_btf(sk);
}

SEC("fentry/tcp_v6_connect")
int BPF_PROG(fentry_tcp_v6_connect, struct sock *sk)
{
	return connect_btf(sk);
}

SEC("fentry/tcp_rcv_state_process")
int BPF_PROG(fentry_tcp_rcv_state_process, struct sock *sk)
{
	struct piddata *p;
	u64 ts, delta_us;

	if (sk->__sk_common.skc_state != TCP_SYN_SENT)
		return 0;
	p = bpf_sk_storage_get(&start, sk, 0, 0);
	if (!p || !p->ts)
		return 0;
	ts = bpf_ktime_get_ns();
	if (check(p, ts, &delta_us))
		emit(sk, p, ts, delta_us, true);
	p->ts = 0;
	return 0;
}

/* ---------------- kprobe fallback ---------------- */

static __always_inline int connect_raw(struct sock *sk)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	struct piddata piddata = {};

	if (targ_tgid && targ_tgid != tgid)
		return 0;
	fill_pid(&piddata, tgid);
	bpf_map_update_elem(&start_raw, &sk, &piddata, 0);
	return 0;
}

SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
{
	return connect_raw(sk);
}

SEC("kprobe/tcp_v6_connect")
int BPF_KPROBE(tcp_v6_connect, struct sock *sk)
{
	return connect_raw(sk);
}

SEC("kprobe/tcp_rcv_state_process")
int BPF_KPROBE(tcp_rcv_state_process, struct sock *sk)
{
	struct piddata *p;
	u64 ts, delta_us;

	if (BPF_CORE_READ(sk, __sk_common.skc_state) != TCP_SYN_SENT)
		return 0;
	p = bpf_map_lookup_elem(&start_raw, &sk);
	if (!p)
		return 0;
	ts = bpf_ktime_get_ns();
	if (check(p, ts, &delta_us))
		emit(sk, p, ts, delta_us, false);
	bpf_map_delete_elem(&start_raw, &sk);
	return 0;
}

SEC("tracepoint/tcp/tcp_destroy_sock")
int tcp_destroy_sock(struct trace_event_raw_tcp_event_sk *ctx)
{
	const struct sock *sk = ctx->skaddr;

	bpf_map_delete_elem(&start_raw, &sk);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
