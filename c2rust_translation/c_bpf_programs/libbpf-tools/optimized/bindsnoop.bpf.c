// SPDX-License-Identifier: GPL-2.0
//
// Aggressively optimized bindsnoop. Program/map names and event layout
// unchanged.
//
//  [X1] kprobe + kretprobe on inet_bind / inet6_bind (tid -> socket HASH in
//       between) are fused into one fexit per family that sees the socket
//       and the return value together. The entry names remain as no-op
//       fentry programs.
//  [L4] the `ports` lookup only happens when filter_by_port is set (the
//       original looked it up on every bind and then ignored the result).
//  [L1] fexit: socket->sk, bound_dev_if, sk_protocol, reuse/reuseport and
//       the IPv6 address are plain loads; inet_sock fields (sport, IPv4
//       address, freebind/transparent/bind_address_no_port), which lie
//       outside struct sock, stay probe reads.
//  [S5] events: PERF_EVENT_ARRAY -> RINGBUF, built in place (zeroed first).
//       Userspace must use ring_buffer__new().
// The inet_sock option getters are provided here (this tree's
// core_fixes.bpf.h lacks them, which is why the original cannot load).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define MAX_ENTRIES	10240
#define MAX_PORTS	1024

const volatile bool filter_cg = false;
const volatile pid_t target_pid = 0;
const volatile bool ignore_errors = true;
const volatile bool filter_by_port = false;

#define TASK_COMM_LEN	16

struct bind_event {
	__u8 addr[16];
	__u64 ts_us;
	__u32 pid;
	__u32 bound_dev_if;
	int ret;
	__u16 port;
	__u16 proto;
	__u8 opts;
	__u8 ver;
	char task[TASK_COMM_LEN];
};

union bind_options {
	__u8 data;
	struct {
		__u8 freebind : 1;
		__u8 transparent : 1;
		__u8 bind_address_no_port : 1;
		__u8 reuseaddress : 1;
		__u8 reuseport : 1;
	} fields;
};

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_PORTS);
	__type(key, __u16);
	__type(value, __u16);
} ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* <= 6.5: bitfields in struct inet_sock; >= 6.6: bits of inet_flags */
struct inet_sock___old {
	__u8 freebind : 1;
	__u8 transparent : 1;
	__u8 bind_address_no_port : 1;
} __attribute__((preserve_access_index));

struct inet_sock___new {
	unsigned long inet_flags;
} __attribute__((preserve_access_index));

enum { INET_FLAGS_FREEBIND___x = 11, INET_FLAGS_TRANSPARENT___x = 15,
       INET_FLAGS_BIND_ADDRESS_NO_PORT___x = 18 };

static __always_inline __u8 inet_opts(void *inet)
{
	struct inet_sock___old *o = inet;
	union bind_options opts = {};

	if (bpf_core_field_exists(o->freebind)) {
		opts.fields.freebind = BPF_CORE_READ_BITFIELD_PROBED(o, freebind);
		opts.fields.transparent = BPF_CORE_READ_BITFIELD_PROBED(o, transparent);
		opts.fields.bind_address_no_port = BPF_CORE_READ_BITFIELD_PROBED(o, bind_address_no_port);
	} else {
		unsigned long f = BPF_CORE_READ((struct inet_sock___new *)inet, inet_flags);

		opts.fields.freebind = (f >> INET_FLAGS_FREEBIND___x) & 1;
		opts.fields.transparent = (f >> INET_FLAGS_TRANSPARENT___x) & 1;
		opts.fields.bind_address_no_port = (f >> INET_FLAGS_BIND_ADDRESS_NO_PORT___x) & 1;
	}
	return opts.data;
}

static __always_inline int bind_done(struct socket *socket, int ret, short ver)
{
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct inet_sock *inet;
	union bind_options opts;
	struct bind_event *e;
	struct sock *sk;
	__u16 sport;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (target_pid && target_pid != pid)
		return 0;
	if (ignore_errors && ret != 0)
		return 0;
	sk = socket->sk;
	inet = (struct inet_sock *)sk;
	sport = bpf_ntohs(BPF_CORE_READ(inet, inet_sport));
	if (filter_by_port && !bpf_map_lookup_elem(&ports, &sport))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	__builtin_memset(e, 0, sizeof(*e));
	opts.data = inet_opts(inet);
	opts.fields.reuseaddress = BPF_CORE_READ_BITFIELD(sk, __sk_common.skc_reuse);
	opts.fields.reuseport = BPF_CORE_READ_BITFIELD(sk, __sk_common.skc_reuseport);
	e->opts = opts.data;
	e->ts_us = bpf_ktime_get_ns() / 1000;
	e->pid = pid;
	e->port = sport;
	e->bound_dev_if = sk->__sk_common.skc_bound_dev_if;
	e->ret = ret;
	e->proto = sk->sk_protocol;
	bpf_get_current_comm(&e->task, sizeof(e->task));
	e->ver = ver;
	if (ver == 4)
		bpf_probe_read_kernel(&e->addr, sizeof(e->addr), &inet->inet_saddr);
	else
		__builtin_memcpy(&e->addr, &sk->__sk_common.skc_v6_rcv_saddr, 16);
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("fentry/inet_bind")
int BPF_PROG(ipv4_bind_entry, struct socket *socket)
{
	return 0;	/* work happens in the fexit */
}

SEC("fexit/inet_bind")
int BPF_PROG(ipv4_bind_exit, struct socket *socket, struct sockaddr *uaddr, int addr_len, int ret)
{
	return bind_done(socket, ret, 4);
}

SEC("fentry/inet6_bind")
int BPF_PROG(ipv6_bind_entry, struct socket *socket)
{
	return 0;
}

SEC("fexit/inet6_bind")
int BPF_PROG(ipv6_bind_exit, struct socket *socket, struct sockaddr *uaddr, int addr_len, int ret)
{
	return bind_done(socket, ret, 6);
}

char LICENSE[] SEC("license") = "GPL";
