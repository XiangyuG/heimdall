// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2020 Wenbo Zhang
//
// Aggressively optimized runqlat. Program/map names unchanged.
//
//  [S3] start: HASH(pid) -> TASK_STORAGE keyed directly by the BTF task
//       pointers the tracepoints hand us (p / prev / next). sched_switch
//       does one storage lookup per task instead of hash update + lookup +
//       delete. Consuming a stamp = writing 0. Kernel >= 5.11.
//  [L1] tp_btf: tgid/pid/__state/comm are plain loads, no probe reads.
//  [C1+S2+S1] default mode (no per-process/thread/pidns key) keys every
//       sample to the constant -1: those go to a per-CPU sharded .bss
//       histogram hist_all[cpu] with plain adds instead of a hash lookup +
//       contended atomic on one shared value. Userspace sums hist_all over
//       CPUs. (The comm of that aggregate entry, which runqlat never prints,
//       is not recorded.) Keyed modes still use `hists`.
//  [L6] keyed miss path: one NOEXIST insert of a value that already
//       carries the comm and the first sample.
//  The raw_tp fallbacks keep the CO-RE probe reads (no BTF pointers there).
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "core_fixes.bpf.h"
#include "opt_common.bpf.h"

#define MAX_ENTRIES	10240
#define TASK_RUNNING 	0
#define TASK_COMM_LEN	16
#define MAX_SLOTS	26
#define ROW		32

struct hist {
	__u32 slots[MAX_SLOTS];
	char comm[TASK_COMM_LEN];
};

const volatile bool filter_cg = false;
const volatile bool targ_per_process = false;
const volatile bool targ_per_thread = false;
const volatile bool targ_per_pidns = false;
const volatile bool targ_ms = false;
const volatile pid_t targ_tgid = 0;

struct {
	__uint(type, BPF_MAP_TYPE_CGROUP_ARRAY);
	__type(key, u32);
	__type(value, u32);
	__uint(max_entries, 1);
} cgroup_map SEC(".maps");

DEFINE_TASK_TS_MAP(start);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u32);
	__type(value, struct hist);
} hists SEC(".maps");

__u32 hist_all[NR_SHARDS][ROW] __attribute__((aligned(64))) = {};

#define KEYED (targ_per_process || targ_per_thread || targ_per_pidns)

static __always_inline void enqueue(struct task_struct *p, u32 tgid, u32 pid)
{
	u64 *tsp;

	if (!pid)
		return;
	if (targ_tgid && targ_tgid != tgid)
		return;
	tsp = bpf_task_storage_get(&start, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (tsp)
		*tsp = bpf_ktime_get_ns();
}

static __always_inline unsigned int pid_namespace(struct task_struct *task)
{
	struct pid *pid = task->thread_pid;
	unsigned int level = pid->level;
	struct upid upid;

	bpf_core_read(&upid, sizeof(upid), &pid->numbers[level]);
	return BPF_CORE_READ(upid.ns, ns.inum);
}

static __always_inline unsigned int pid_namespace_core(struct task_struct *task)
{
	struct pid *pid = BPF_CORE_READ(task, thread_pid);
	unsigned int level = BPF_CORE_READ(pid, level);
	struct upid upid;

	bpf_core_read(&upid, sizeof(upid), &pid->numbers[level]);
	return BPF_CORE_READ(upid.ns, ns.inum);
}

static __always_inline void record(struct task_struct *next, u32 pid, s64 delta,
				   const bool btf)
{
	struct hist *histp;
	u64 slot;
	u32 hkey;

	if (targ_ms)
		delta /= 1000000U;
	else
		delta /= 1000U;
	slot = log2_u64(delta);
	if (slot >= MAX_SLOTS)
		slot = MAX_SLOTS - 1;

	if (!KEYED) {
		u64 cpu = shard_id();

		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
		return;
	}
	if (targ_per_process)
		hkey = btf ? next->tgid : BPF_CORE_READ(next, tgid);
	else if (targ_per_thread)
		hkey = pid;
	else
		hkey = btf ? pid_namespace(next) : pid_namespace_core(next);
	histp = bpf_map_lookup_elem(&hists, &hkey);
	if (!histp) {
		struct hist init = {};

		init.slots[slot] = 1;
		bpf_probe_read_kernel_str(&init.comm, sizeof(init.comm), next->comm);
		if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
			return;
		histp = bpf_map_lookup_elem(&hists, &hkey);
		if (!histp)
			return;
	}
	__sync_fetch_and_add(&histp->slots[slot], 1);
}

static __always_inline int handle_switch_btf(struct task_struct *prev, struct task_struct *next)
{
	u64 *tsp;
	s64 delta;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (task_state_btf(prev) == TASK_RUNNING)
		enqueue(prev, prev->tgid, prev->pid);

	tsp = bpf_task_storage_get(&start, next, 0, 0);
	if (!tsp || !*tsp)
		return 0;
	delta = bpf_ktime_get_ns() - *tsp;
	*tsp = 0;
	if (delta < 0)
		return 0;
	record(next, next->pid, delta, true);
	return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(sched_wakeup, struct task_struct *p)
{
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	enqueue(p, p->tgid, p->pid);
	return 0;
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(sched_wakeup_new, struct task_struct *p)
{
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	enqueue(p, p->tgid, p->pid);
	return 0;
}

SEC("tp_btf/sched_switch")
int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	return handle_switch_btf(prev, next);
}

/* raw_tp fallbacks (kernels without tp_btf): task storage needs BTF task
 * pointers, so these keep the original HASH-based bookkeeping. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u32);
	__type(value, u64);
} start_raw SEC(".maps");

static __always_inline int enqueue_raw(u32 tgid, u32 pid)
{
	u64 ts;

	if (!pid)
		return 0;
	if (targ_tgid && targ_tgid != tgid)
		return 0;
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start_raw, &pid, &ts, BPF_ANY);
	return 0;
}

SEC("raw_tp/sched_wakeup")
int BPF_PROG(handle_sched_wakeup, struct task_struct *p)
{
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	return enqueue_raw(BPF_CORE_READ(p, tgid), BPF_CORE_READ(p, pid));
}

SEC("raw_tp/sched_wakeup_new")
int BPF_PROG(handle_sched_wakeup_new, struct task_struct *p)
{
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	return enqueue_raw(BPF_CORE_READ(p, tgid), BPF_CORE_READ(p, pid));
}

SEC("raw_tp/sched_switch")
int BPF_PROG(handle_sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
{
	u64 *tsp;
	s64 delta;
	u32 pid;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (get_task_state(prev) == TASK_RUNNING)
		enqueue_raw(BPF_CORE_READ(prev, tgid), BPF_CORE_READ(prev, pid));
	pid = BPF_CORE_READ(next, pid);
	tsp = bpf_map_lookup_elem(&start_raw, &pid);
	if (!tsp)
		return 0;
	delta = bpf_ktime_get_ns() - *tsp;
	bpf_map_delete_elem(&start_raw, &pid);
	if (delta >= 0)
		record(next, pid, delta, false);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
