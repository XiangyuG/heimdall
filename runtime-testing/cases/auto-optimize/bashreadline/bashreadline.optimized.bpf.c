/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright (c) 2021 Facebook */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN 16
#define MAX_LINE_SIZE 80

struct str_t {
	__u32 pid;
	char str[MAX_LINE_SIZE];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} events SEC(".maps");

SEC("uretprobe/readline")
int BPF_URETPROBE(printret, const void *ret) {
	struct str_t data;
	char comm[TASK_COMM_LEN];
	u32 pid;

	if (!ret)
		return 0;

	bpf_get_current_comm(&comm, sizeof(comm));
	if (({ unsigned long long __ebpf_opt_1_0 = (unsigned long long)((((unsigned long long)((int)(comm[0]))) ^ ((unsigned long long)((int)('b')))) | (((unsigned long long)((int)(comm[1]))) ^ ((unsigned long long)((int)('a')))) | (((unsigned long long)((int)(comm[2]))) ^ ((unsigned long long)((int)('s')))) | (((unsigned long long)((int)(comm[3]))) ^ ((unsigned long long)((int)('h')))) | (((unsigned long long)((int)(comm[4]))) ^ ((unsigned long long)((int)(0))))); (int)((__ebpf_opt_1_0 | (0ULL - __ebpf_opt_1_0)) >> 63); }) )
		return 0;

	pid = bpf_get_current_pid_tgid() >> 32;
	data.pid = pid;
	bpf_probe_read_user_str(&data.str, sizeof(data.str), ret);

	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &data, sizeof(data));

	return 0;
};

char LICENSE[] SEC("license") = "GPL";