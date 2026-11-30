// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2022 Francis Laniel <flaniel@linux.microsoft.com>
//
// Aggressively optimized tcptop. Program/map names unchanged.
//
//  [L6] hit path: the counter is bumped in place and that is all. The
//       original then did bpf_map_update_elem(BPF_EXIST) of the value onto
//       itself (bucket lock + 24-byte copy for nothing).
//  [X3+L1] tcp_sendmsg / tcp_cleanup_rbuf are hooked with fentry instead of
//       kprobe: family, ports and addresses are plain loads off the BTF sock
//       pointer instead of 5 bpf_probe_read_kernel() calls.
//  [L4] pid / family filters run before the cgroup helper.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#define TASK_COMM_LEN 16

struct ip_key_t {
	unsigned __int128 saddr;
	unsigned __int128 daddr;
	__u32 pid;
	char name[TASK_COMM_LEN];
	__u16 lport;
	__u16 dport;
	__u16 family;
};

struct traffic_t {
	size_t sent;
	size_t received;
};

/* Taken from kernel include/linux/socket.h. */
#define AF_INET		2	/* Internet IP Protocol 	*/
#define AF_INET6	10	/* IP version 6			*/

const volatile bool filter_cg = false;
const volatile pid_t target_pid = -1;
const volatile int target_family = -1;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, struct ip_key_t);
	__type(value, struct traffic_t);
} ip_map SEC(".maps");

static __always_inline int probe_ip(bool receiving, struct sock *sk, size_t size)
{
	struct ip_key_t ip_key = {};
	struct traffic_t *trafficp;
	u16 family;
	u32 pid;

	pid = bpf_get_current_pid_tgid() >> 32;
	if (target_pid != -1 && target_pid != pid)
		return 0;
	family = sk->__sk_common.skc_family;
	if (target_family != -1 && target_family != family)
		return 0;
	/* drop */
	if (family != AF_INET && family != AF_INET6)
		return 0;
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;

	ip_key.pid = pid;
	bpf_get_current_comm(&ip_key.name, sizeof(ip_key.name));
	ip_key.lport = sk->__sk_common.skc_num;
	ip_key.dport = bpf_ntohs(sk->__sk_common.skc_dport);
	ip_key.family = family;
	if (family == AF_INET) {
		ip_key.saddr = sk->__sk_common.skc_rcv_saddr;
		ip_key.daddr = sk->__sk_common.skc_daddr;
	} else {
		__builtin_memcpy(&ip_key.saddr, &sk->__sk_common.skc_v6_rcv_saddr, 16);
		__builtin_memcpy(&ip_key.daddr, &sk->__sk_common.skc_v6_daddr, 16);
	}

	trafficp = bpf_map_lookup_elem(&ip_map, &ip_key);
	if (trafficp) {
		if (receiving)
			trafficp->received += size;
		else
			trafficp->sent += size;
		return 0;
	}
	struct traffic_t init = {
		.sent = receiving ? 0 : size,
		.received = receiving ? size : 0,
	};

	bpf_map_update_elem(&ip_map, &ip_key, &init, BPF_NOEXIST);
	return 0;
}

SEC("fentry/tcp_sendmsg")
int BPF_PROG(tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
{
	return probe_ip(false, sk, size);
}

SEC("fentry/tcp_cleanup_rbuf")
int BPF_PROG(tcp_cleanup_rbuf, struct sock *sk, int copied)
{
	if (copied <= 0)
		return 0;
	return probe_ip(true, sk, copied);
}

char LICENSE[] SEC("license") = "GPL";