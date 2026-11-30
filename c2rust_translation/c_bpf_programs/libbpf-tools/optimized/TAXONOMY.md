# eBPF Optimization Summary for libbpf-tools

## 1. Barrier: Tiers T0–T5

By default, the checker proves one claim: for **every** input, **one invocation** of each program produces **identical** return value, map contents and globals.

Tiers are ordered by how much of that claim must be relaxed:
### 1.1 Tier definitions

| Tier | Name | What must be supplied | Who guarantees correctness |
|---|---|---|---|
| **T0** | No assumption | Nothing | The checker |
| **T1** | Config/input range | `range`, `ignore flag of` (DSL v0.1) | The checker, plus a developer confirming the configuration domain |
| **T2** | Environment assumption | `stable`, `nofail`, `not_full`, `skew`, `invariant … across …`, `absent` | **A human** (the checker trusts the assumption) |
| **T3** | State correspondence (binding) | An abstraction function α from optimized state to original state, e.g. `sum(...)`, `stackid(k)`, `task(tid)` | The checker **proves** α is preserved; a human ensures userspace actually applies α |
| **T4** | Relaxed observation contract | `private`, `cstring`, `dontcare`, `stale`, `stream … unordered_across_cpu` | **A human** (the user does not consume the difference) |
| **T5** | Cross-invocation | A product program or trace refinement over entry and exit, plus a cross-invocation binding | Requires a different checker |

### 1.2 Reading the tiers

**T2 vs. T3: trusted vs. proved.**
- A T2 assumption is added to the solver as a constraint. If the assumption is false, the proof is meaningless.
- A T3 binding is a proof obligation. If the binding is wrong, the proof fails. For example, a `sum` binding on biopattern's `last_sector` automatically produces a counterexample.
- What remains to be trusted for T3 is that userspace implements α, plus any side conditions α itself needs (for example, `stackid` must be injective).

**T2 vs. T4: same output vs. different output.**
- T2 says the outputs are identical *given* the assumption.
- T4 admits the outputs differ and claims the consumer does not care. It is a promise about the consumer, not about the kernel.

**Combined tiers.** One optimization may need several tiers. It is acceptable only if every one is discharged.

---

## 2. Categories: L / S / C / X

| Category | Changes | Keeps | Userspace change |
|---|---|---|---|
| **L** Local rewrite | Instructions inside one invocation | Map definitions, event layout, attach point, every observed byte | None |
| **S** State/storage layout | Map type, key, value shape or location | The abstract value being computed | Usually yes (e.g. sum per-CPU values) |
| **C** Contract / configuration | What counts as "equal" | The outputs the user cares about | None, but the user must accept the difference |
| **X** Cross-invocation structure | How work is split between programs, or where they attach | Tool-level behavior | Usually none |

### 2.1 L: Local rewrites

| ID | Optimization | Why it is faster | Preconditions / pitfalls |
|---|---|---|---|
| **L1** | Direct load through a BTF pointer instead of `bpf_probe_read_kernel` / `BPF_CORE_READ` | Each helper call (~10–30 ns) becomes one `mov` plus an exception-table entry (~1 ns) | The pointer must be BTF-typed: fentry/fexit/tp_btf args, `get_current_task_btf()`, or the tracepoint ctx. kprobe/raw_tp args are not, so the raw_tp fallbacks keep probe reads. Fields beyond the BTF type (`inet_sock` via `struct sock *`) must stay probe reads. Equivalent because a faulting BTF load zeroes the destination, just like a failed probe read. |
| **L2** | Read a field or call a pure helper once (CSE) | Saves one helper call per duplicate | Merging two reads of a *mutable* field removes a race outcome, e.g. `sk_state` changing between the two reads. |
| **L3** | Batch adjacent field reads into one probe read | Fewer helper calls | Failure granularity changes from per-field zeroing to all-or-nothing. **Not used**: wherever L3 would apply, L1 is cheaper. |
| **L4** | Hoist cheap, side-effect-free filters; sink expensive work below early exits | Filtered events skip the expensive helpers | Moved code must be side-effect free; map updates and output cannot move. Moving `ktime` shifts timestamps. |
| **L5** | Drop redundant `= {}` zeroing | Saves N/8 stores per event | Every observed byte must be overwritten later. **Padding** is observed (map-key comparison, emitted events), so padded structs keep `memset`. |
| **L6** | Fewer map operations | Each hash op costs 20–60 ns | When a `NOEXIST` insert fails (insert race or full map), the code must fall back to lookup-and-add, or counts are lost. |
| **L7** | `__always_inline` plus constant folding | Removes a BPF-to-BPF call and runtime branches | Larger code size; still well under the verifier limits here. |
| **L8** | Fixed-length read → `_str` read with a right-sized buffer | Copies only the real string length; smaller map value | Bytes after the NUL differ. The map value layout changes, so the userspace header must change too. |
| **A1** | Drop atomics on values that only one thread writes | Plain read-modify-write instead of `lock` ops and CAS | Valid only with exactly one writer per value. *(Labeled "T0" in `OPTIMIZATIONS.md`.)* |

Each example below gives the original code, the optimized code, and the diff between them. Snippets are trimmed to the relevant lines.

#### L1 example: exitsnoop

Original:
```c
task = (struct task_struct *)bpf_get_current_task();   /* plain pointer */
exit_code = BPF_CORE_READ(task, exit_code);            /* probe read #1 */
...
event.start_time = BPF_CORE_READ(task, start_time);    /* probe read #2 */
event.ppid = BPF_CORE_READ(task, real_parent, tgid);   /* probe reads #3, #4 */
```
Optimized:
```c
task = bpf_get_current_task_btf();                     /* BTF-typed pointer */
exit_code = task->exit_code;                           /* plain load */
...
e->start_time = task->start_time;                      /* plain load */
e->ppid = task->real_parent->tgid;                     /* two plain loads */
```
Diff:
```diff
-	task = (struct task_struct *)bpf_get_current_task();
-	exit_code = BPF_CORE_READ(task, exit_code);
+	task = bpf_get_current_task_btf();
+	exit_code = task->exit_code;
 	...
-	event.start_time = BPF_CORE_READ(task, start_time);
-	event.ppid = BPF_CORE_READ(task, real_parent, tgid);
+	e->start_time = task->start_time;
+	e->ppid = task->real_parent->tgid;
```
Net effect: 4 helper calls become 4 loads. Only the source of `task` changed; the fields read are identical.

#### L2 example: offcputime

Original: `allow_record()` reads `pid`, `tgid` and `flags` once to filter, then `handle_sched_switch()` reads each of them again to build the key.
```c
static bool allow_record(struct task_struct *t)
{
	u32 tgid = BPF_CORE_READ(t, tgid);                 /* read 1 */
	u32 pid = BPF_CORE_READ(t, pid);                   /* read 1 */
	...
	if (user_threads_only && (BPF_CORE_READ(t, flags) & PF_KTHREAD))   /* read 1 */
	...
}

	if (allow_record(prev)) {
		pid = BPF_CORE_READ(prev, pid);                /* read 2 */
		...
		i_key.key.tgid = BPF_CORE_READ(prev, tgid);    /* read 2 */
		...
		if (BPF_CORE_READ(prev, flags) & PF_KTHREAD)   /* read 2 */
```
Optimized: each field is read once and passed down.
```c
static __always_inline bool allow(u32 tgid, u32 pid, u32 flags, long st)
{
	...
	if (user_threads_only && (flags & PF_KTHREAD))
	...
}

	u32 pid = prev->pid, tgid = prev->tgid, flags = prev->flags;   /* one read each */

	if (allow(tgid, pid, flags, ...)) {
		...
		fill_key(ctx, &ik->key, pid, tgid, flags);
```
Diff:
```diff
-static bool allow_record(struct task_struct *t)
+static __always_inline bool allow(u32 tgid, u32 pid, u32 flags, long st)
 {
-	u32 tgid = BPF_CORE_READ(t, tgid);
-	u32 pid = BPF_CORE_READ(t, pid);
 	...
-	if (user_threads_only && (BPF_CORE_READ(t, flags) & PF_KTHREAD))
+	if (user_threads_only && (flags & PF_KTHREAD))
 ...
-	if (allow_record(prev)) {
-		pid = BPF_CORE_READ(prev, pid);
-		i_key.key.tgid = BPF_CORE_READ(prev, tgid);
-		if (BPF_CORE_READ(prev, flags) & PF_KTHREAD)
+	u32 pid = prev->pid, tgid = prev->tgid, flags = prev->flags;
+	if (allow(tgid, pid, flags, ...)) {
+		fill_key(ctx, &ik->key, pid, tgid, flags);
```
Net effect: 6 reads become 3. In this version the 3 remaining reads are also direct loads (L1).

#### L3 example (illustrative; not applied)

Original:
```c
saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
```
Optimized:
```c
struct sock_common c;
bpf_probe_read_kernel(&c, sizeof(c), &sk->__sk_common);
saddr = c.skc_rcv_saddr; daddr = c.skc_daddr; dport = c.skc_dport;
```
Diff:
```diff
-	saddr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
-	daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
-	dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
+	struct sock_common c;
+	bpf_probe_read_kernel(&c, sizeof(c), &sk->__sk_common);
+	saddr = c.skc_rcv_saddr; daddr = c.skc_daddr; dport = c.skc_dport;
```
Net effect: 3 helper calls become 1. However, if any byte of `c` is unreadable, all three values become 0.

#### L4 example: tcptop

Original: the expensive cgroup helper runs first, before the cheap pid and family checks.
```c
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))   /* expensive */
		return 0;
	pid = bpf_get_current_pid_tgid() >> 32;
	if (target_pid != -1 && target_pid != pid)
		return 0;
	family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (target_family != -1 && target_family != family)
		return 0;
	if (family != AF_INET && family != AF_INET6)
		return 0;
```
Optimized: the cheap checks come first, and the cgroup helper runs last.
```c
	pid = bpf_get_current_pid_tgid() >> 32;
	if (target_pid != -1 && target_pid != pid)
		return 0;
	family = sk->__sk_common.skc_family;
	if (target_family != -1 && target_family != family)
		return 0;
	if (family != AF_INET && family != AF_INET6)
		return 0;
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))   /* moved down */
		return 0;
```
Diff:
```diff
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
-		return 0;
-
 	pid = bpf_get_current_pid_tgid() >> 32;
 	if (target_pid != -1 && target_pid != pid)
 		return 0;
 	...
 	if (family != AF_INET && family != AF_INET6)
 		return 0;
+	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+		return 0;
```
Net effect: sockets rejected by pid or family never pay for the cgroup helper. Every check is a pure read, so the order does not change the result.

#### L5 example: runqslower

Original: every `sched_switch` zeroes a 48 B event and a 16 B comm buffer, even though most switches return early.
```c
static int handle_switch(void *ctx, struct task_struct *prev, struct task_struct *next)
{
	struct event event = {};               /* 48 B zeroed on every switch */
	u64 *tsp, delta_us;
	u32 pid;
	char comm[TASK_COMM_LEN] = {};         /* 16 B zeroed on every switch */
	...
	event.pid = pid;
	event.prev_pid = BPF_CORE_READ(prev, pid);
	event.delta_us = delta_us;
	bpf_probe_read_kernel_str(&event.task, sizeof(event.task), next->comm);
	bpf_probe_read_kernel_str(&event.prev_task, sizeof(event.prev_task), prev->comm);
```
Optimized: no zeroing. Every field of the event is written, and `comm` is fully overwritten by a 16 B copy.
```c
	char comm[TASK_COMM_LEN];              /* not zeroed */
	...
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);   /* not zeroed */
	e->pid = pid;
	e->prev_pid = prev_pid;
	e->delta_us = delta_us;
	__builtin_memcpy(e->task, next->comm, TASK_COMM_LEN);
	__builtin_memcpy(e->prev_task, prev->comm, TASK_COMM_LEN);
```
Diff:
```diff
-	struct event event = {};
-	char comm[TASK_COMM_LEN] = {};
+	char comm[TASK_COMM_LEN];
+	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
 	...
-	event.pid = pid;
+	e->pid = pid;
 	...
-	bpf_probe_read_kernel_str(&event.task, sizeof(event.task), next->comm);
+	__builtin_memcpy(e->task, next->comm, TASK_COMM_LEN);
```
Net effect: 8 stores saved on every switch. `struct event` has no padding (`u32 + u32 + u64 + 16 B + 16 B`), so no observed byte is left uninitialized.

#### L6 example: tcptop

Original: after a hit, the value is updated in place through the map pointer and then written back onto itself.
```c
	trafficp = bpf_map_lookup_elem(&ip_map, &ip_key);
	if (!trafficp) {
		struct traffic_t zero;
		...
		bpf_map_update_elem(&ip_map, &ip_key, &zero, BPF_NOEXIST);
	} else {
		if (receiving)
			trafficp->received += size;        /* already updates the map */
		else
			trafficp->sent += size;
		bpf_map_update_elem(&ip_map, &ip_key, trafficp, BPF_EXIST);   /* copies the value onto itself */
	}
```
Optimized:
```c
	trafficp = bpf_map_lookup_elem(&ip_map, &ip_key);
	if (trafficp) {
		if (receiving)
			trafficp->received += size;
		else
			trafficp->sent += size;
		return 0;                               /* no write-back */
	}
	struct traffic_t init = { .sent = receiving ? 0 : size, .received = receiving ? size : 0 };
	bpf_map_update_elem(&ip_map, &ip_key, &init, BPF_NOEXIST);
```
Diff:
```diff
 	trafficp = bpf_map_lookup_elem(&ip_map, &ip_key);
-	if (!trafficp) {
-		...
-		bpf_map_update_elem(&ip_map, &ip_key, &zero, BPF_NOEXIST);
-	} else {
+	if (trafficp) {
 		if (receiving)
 			trafficp->received += size;
 		else
 			trafficp->sent += size;
-
-		bpf_map_update_elem(&ip_map, &ip_key, trafficp, BPF_EXIST);
+		return 0;
 	}
+	struct traffic_t init = { ... };
+	bpf_map_update_elem(&ip_map, &ip_key, &init, BPF_NOEXIST);
```
Net effect: the hit path goes from 2 map operations to 1. `lookup` returns a pointer into the map, so the `+=` has already taken effect.

A second L6 pattern, from syscount, replaces `bpf_map_lookup_or_try_init`:
```diff
-	val = bpf_map_lookup_or_try_init(&data, &key, &zero);   /* miss: lookup, update(0), lookup */
-	if (val) {
-		__sync_fetch_and_add(&val->count, 1);
+	val = bpf_map_lookup_elem(&data, &key);
+	if (!val) {
+		struct data_t init = { .count = 1, .total_ns = lat };
+		if (!bpf_map_update_elem(&data, &key, &init, BPF_NOEXIST))
+			return 0;                                  /* inserted with the final value */
+		val = bpf_map_lookup_elem(&data, &key);        /* lost the race: add to the winner's entry */
+		if (!val)
+			return 0;
+	}
```

#### L7 example: fsdist

Original: `probe_return` is a separate BPF-to-BPF function, so `op` is a runtime argument and the range check executes on every call.
```c
static int probe_return(enum fs_file_op op)
{
	...
	if (op >= F_MAX_OP)                 /* runtime check */
		goto cleanup;
	...
	__sync_fetch_and_add(&hists[op].slots[slot], 1);
}

SEC("kretprobe/dummy_file_read")
int BPF_KRETPROBE(file_read_exit) { return probe_return(F_READ); }
```
Optimized: inlined into each SEC program, `op` is a compile-time constant. The check folds away, and `hists[op]` becomes a fixed offset.
```c
static __always_inline int probe_return(enum fs_file_op op)
{
	...
	SHARD_ADD(cpu, hists[cpu][op].slots[slot], 1);   /* op is constant */
}
```
Diff:
```diff
-static int probe_return(enum fs_file_op op)
+static __always_inline int probe_return(enum fs_file_op op)
 {
 	...
-	if (op >= F_MAX_OP)
-		goto cleanup;
```
Net effect: one call/return pair and one branch fewer per event.

#### L8 example: filetop

Original: always copies 4096 bytes, even though `d_name` is a single path component of at most 255 bytes.
```c
#define PATH_MAX	4096
struct file_stat { ...; char filename[PATH_MAX]; ... };

static void get_file_path(struct file *file, char *buf, size_t size)
{
	struct qstr dname;

	dname = BPF_CORE_READ(file, f_path.dentry, d_name);
	bpf_probe_read_kernel(buf, size, dname.name);       /* 4096 B, fixed length */
}
```
Optimized: copies up to the NUL, into a 256 B buffer.
```c
#define NAME_MAX	255
#define FILENAME_LEN	(NAME_MAX + 1)
struct file_stat { ...; char filename[FILENAME_LEN]; ... };

	bpf_probe_read_kernel_str(v.filename, sizeof(v.filename),
				  file->f_path.dentry->d_name.name);   /* stops at NUL */
```
Diff:
```diff
-#define PATH_MAX	4096
+#define NAME_MAX	255
+#define FILENAME_LEN	(NAME_MAX + 1)
 ...
-	char filename[PATH_MAX];
+	char filename[FILENAME_LEN];
 ...
-	dname = BPF_CORE_READ(file, f_path.dentry, d_name);
-	bpf_probe_read_kernel(buf, size, dname.name);
+	bpf_probe_read_kernel_str(v.filename, sizeof(v.filename),
+				  file->f_path.dentry->d_name.name);
```
Net effect: about 20 bytes are copied instead of 4096, and the map value shrinks about 14×. Bytes after the NUL are now 0 instead of whatever followed the name in memory.

#### A1 example: futexctn

Original: every update is atomic, even in per-thread mode, where the key contains the thread's own `pid_tgid` and only that thread ever writes the value.
```c
	__sync_fetch_and_add(&histp->slots[slot], 1);
	__sync_fetch_and_add(&histp->contended, 1);
	__sync_fetch_and_add(&histp->total_elapsed, delta);
	min = __sync_fetch_and_add(&histp->min, 0);          /* atomic read */
	if (!min || min > delta)
		__sync_val_compare_and_swap(&histp->min, min, delta);
	max = __sync_fetch_and_add(&histp->max, 0);
	if (max < delta)
		__sync_val_compare_and_swap(&histp->max, max, delta);
```
Optimized: plain operations when there is a single writer; summary mode, where threads share a key, keeps the atomics.
```c
	if (!targ_summary) {
		/* single writer: this thread */
		histp->slots[slot]++;
		histp->contended++;
		histp->total_elapsed += delta;
		if (!histp->min || histp->min > delta)
			histp->min = delta;
		if (histp->max < delta)
			histp->max = delta;
	} else {
		/* original atomic sequence */
	}
```
Diff:
```diff
-	__sync_fetch_and_add(&histp->slots[slot], 1);
-	__sync_fetch_and_add(&histp->contended, 1);
-	__sync_fetch_and_add(&histp->total_elapsed, delta);
-	min = __sync_fetch_and_add(&histp->min, 0);
-	if (!min || min > delta)
-		__sync_val_compare_and_swap(&histp->min, min, delta);
+	if (!targ_summary) {
+		histp->slots[slot]++;
+		histp->contended++;
+		histp->total_elapsed += delta;
+		if (!histp->min || histp->min > delta)
+			histp->min = delta;
+		if (histp->max < delta)
+			histp->max = delta;
+	} else {
+		/* original atomic sequence */
+	}
```
Net effect: in per-thread mode, 5 `lock` operations and 2 CAS become plain loads and stores.

### 2.2 S: State and storage layout

| ID | Optimization | Why it is faster | Preconditions / pitfalls |
|---|---|---|---|
| **S1** | Per-CPU sharding: `.bss` `[cpu]` rows (64 B aligned) or PERCPU_HASH, updated with plain `+=` | Contended `lock xadd` bounces one cache line between all cores (tens to hundreds of ns). A per-CPU row stays in the local L1. | Only **mergeable** aggregates qualify (sum, min, max, argmax, any). It is invalid when the program *reads* the aggregate to branch, e.g. biopattern `last_sector`. The overflow shard keeps atomics (`SHARD_ADD`). Userspace must sum all CPUs and reset all shards. vfsstat currently drops counts on CPU ≥ 512 and should use `shard_id()`. |
| **S2** | Re-key a map, or merge maps that share a key | Shorter keys make jhash and memcmp cheaper. A merged map needs one lookup and one delete instead of two each. | The key mapping must be injective. biostacks: stackid collisions (`BPF_F_FAST_STACK_CMP`, `-EEXIST`) merge distinct stacks. hardiqs: irqactions that share a name must be merged by userspace, and a reused irqaction pointer after `free_irq` keeps a stale name. Merged maps need presence flags. |
| **S3** | HASH keyed by tid/sk → TASK_STORAGE / SK_STORAGE | No hashing and no bucket lock. "Delete" is a store of 0. Storage is freed with the task or socket. | 0 must not be a valid value (true for `ktime`; enum types start at 1). Differences, all improvements: no stale entry when a tid or sk pointer is reused, and no `max_entries` cap. Requires kernel ≥ 5.11 and BTF pointers. raw_tp/kprobe fallbacks keep a `*_raw` HASH. |
| **S4** | HASH → LRU_HASH | A full map no longer costs lookup + failed update + lookup for every new key | When full, LRU evicts old keys while the original drops new ones. LRU can also evict **before** the map is full, because of its per-CPU free lists. |
| **S5** | perf buffer → ringbuf, with the event built in place | No zeroed stack copy, no copy into the perf buffer, less perf bookkeeping | Cross-CPU interleaving differs. **Lost-event reporting disappears**: perf has `lost_cb`, while a failed ringbuf reserve drops silently. The capacity model changes from per-CPU pages to one shared 256 KB buffer. Reserved memory is not zeroed. Requires kernel ≥ 5.8 and `ring_buffer__new` in userspace. |

#### S1 example: vfsstat

Original: one shared counter per stat type, incremented atomically from every CPU.
```c
__u64 stats[S_MAXSTAT] = {};

static __always_inline int inc_stats(int key)
{
	__atomic_add_fetch(&stats[key], 1, __ATOMIC_RELAXED);   /* lock xadd */
	return 0;
}
```
Optimized: one 64 B row per CPU (`S_MAXSTAT` = 8 u64s), incremented with a plain add.
```c
#define MAX_CPUS 512
__u64 stats[MAX_CPUS][S_MAXSTAT] __attribute__((aligned(64))) = {};

static __always_inline int inc_stats(int key)
{
	__u32 cpu = bpf_get_smp_processor_id();

	if (cpu < MAX_CPUS)
		stats[cpu][key]++;                               /* local cache line */
	return 0;
}
```
Diff:
```diff
-__u64 stats[S_MAXSTAT] = {};
+__u64 stats[MAX_CPUS][S_MAXSTAT] __attribute__((aligned(64))) = {};
 
 static __always_inline int inc_stats(int key)
 {
-	__atomic_add_fetch(&stats[key], 1, __ATOMIC_RELAXED);
+	__u32 cpu = bpf_get_smp_processor_id();
+
+	if (cpu < MAX_CPUS)
+		stats[cpu][key]++;
 	return 0;
 }
```
Userspace side: `stats[t]` becomes `Σ_cpu stats[cpu][t]`, and the reset has to clear every row.
Net effect: a contended `lock xadd` becomes one helper call plus a plain add on a CPU-local line (74 → 44 ns/run).

#### S2 example: biosnoop (merge two maps with the same key)

Original: two hashes, both keyed by `struct request *`. Both are written along the I/O path and both are deleted at completion.
```c
struct piddata { char comm[TASK_COMM_LEN]; u32 pid; };
struct stage   { u64 insert; u64 issue; __u32 dev; };
... infobyreq SEC(".maps");   /* HASH: rq -> piddata */
... start     SEC(".maps");   /* HASH: rq -> stage   */

/* completion */
stagep = bpf_map_lookup_elem(&start, &rq);
if (!stagep)
	return 0;
...
piddatap = bpf_map_lookup_elem(&infobyreq, &rq);
if (!piddatap) {
	event.comm[0] = '?';
} else { ... }
...
cleanup:
	bpf_map_delete_elem(&start, &rq);
	bpf_map_delete_elem(&infobyreq, &rq);
```
Optimized: one hash whose value holds both halves, plus a presence flag for each half.
```c
struct reqinfo {
	char comm[TASK_COMM_LEN];	/* piddata */
	u32 pid;
	u32 has_pid;
	u64 insert;			/* stage */
	u64 issue;
	u32 dev;
	u32 has_stage;
};
... start SEC(".maps");   /* HASH: rq -> reqinfo */

/* completion */
ri = bpf_map_lookup_elem(&start, &rq);
if (!ri || !ri->has_stage)
	return 0;
...
if (ri->has_pid) { ... } else { e->comm[0] = '?'; ... }
...
cleanup:
	bpf_map_delete_elem(&start, &rq);
```
Diff (completion path):
```diff
-	stagep = bpf_map_lookup_elem(&start, &rq);
-	if (!stagep)
+	ri = bpf_map_lookup_elem(&start, &rq);
+	if (!ri || !ri->has_stage)
 		return 0;
 	...
-	piddatap = bpf_map_lookup_elem(&infobyreq, &rq);
-	if (!piddatap) {
+	if (ri->has_pid) {
+		__builtin_memcpy(e->comm, ri->comm, TASK_COMM_LEN);
+		e->pid = ri->pid;
+	} else {
 		...
 cleanup:
 	bpf_map_delete_elem(&start, &rq);
-	bpf_map_delete_elem(&infobyreq, &rq);
```
Net effect: completion does 1 lookup + 1 delete instead of 2 + 2. The flags `has_pid` / `has_stage` encode "the entry exists in map A / map B". That encoding is the binding a checker would need: `infobyreq[rq] exists ⇔ start'[rq].has_pid`.

Other S2 shapes in the tree (re-keying rather than merging):
```diff
 /* biostacks: 160 B kernel stack in the key -> 4 B stack id (key 192 B -> 28 B) */
-	i_rqinfop->rqinfo.kern_stack_size =
-		bpf_get_stack(ctx, i_rqinfop->rqinfo.kern_stack,
-			sizeof(i_rqinfop->rqinfo.kern_stack), 0);
+	i_rqinfop->rqinfo.stack_id =
+		bpf_get_stackid(ctx, &stack_traces, BPF_F_FAST_STACK_CMP);

 /* hardiqs: 32 B name in the key -> irqaction pointer (name moves into the value) */
-	bpf_probe_read_kernel_str(&ikey.name, sizeof(ikey.name), BPF_CORE_READ(action, name));
+	ikey.action = (u64)action;
```

#### S3 example: runqlat

Original: a HASH keyed by tid stores the enqueue timestamp. `sched_switch` looks it up and deletes it.
```c
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, u32);
	__type(value, u64);
} start SEC(".maps");

/* enqueue */
ts = bpf_ktime_get_ns();
bpf_map_update_elem(&start, &pid, &ts, BPF_ANY);

/* sched_switch */
pid = BPF_CORE_READ(next, pid);
tsp = bpf_map_lookup_elem(&start, &pid);
if (!tsp)
	return 0;
delta = bpf_ktime_get_ns() - *tsp;
...
cleanup:
	bpf_map_delete_elem(&start, &pid);
```
Optimized: TASK_STORAGE attached to the `task_struct` itself. The value 0 means "no pending stamp".
```c
DEFINE_TASK_TS_MAP(start);   /* BPF_MAP_TYPE_TASK_STORAGE, value u64 */

/* enqueue */
tsp = bpf_task_storage_get(&start, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
if (tsp)
	*tsp = bpf_ktime_get_ns();

/* sched_switch */
tsp = bpf_task_storage_get(&start, next, 0, 0);
if (!tsp || !*tsp)
	return 0;
delta = bpf_ktime_get_ns() - *tsp;
*tsp = 0;                                    /* "delete" */
```
Diff:
```diff
-	ts = bpf_ktime_get_ns();
-	bpf_map_update_elem(&start, &pid, &ts, BPF_ANY);
+	tsp = bpf_task_storage_get(&start, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	if (tsp)
+		*tsp = bpf_ktime_get_ns();
 ...
-	pid = BPF_CORE_READ(next, pid);
-	tsp = bpf_map_lookup_elem(&start, &pid);
-	if (!tsp)
+	tsp = bpf_task_storage_get(&start, next, 0, 0);
+	if (!tsp || !*tsp)
 		return 0;
 	delta = bpf_ktime_get_ns() - *tsp;
-	...
-	bpf_map_delete_elem(&start, &pid);
+	*tsp = 0;
```
Net effect: per context switch, hash update + lookup + delete become two storage gets, which are pointer chases, and one store. Two things change: the key goes from `tid` to the `task_struct *`, and "absent" is now encoded as `*tsp == 0`.

#### S4 example: filetop

Original:
```c
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct file_id);
	__type(value, struct file_stat);
} entries SEC(".maps");
```
Optimized:
```c
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, MAX_ENTRIES);
	__type(key, struct file_id);
	__type(value, struct file_stat);
} entries SEC(".maps");
```
Diff:
```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_LRU_HASH);
 	__uint(max_entries, MAX_ENTRIES);
```
Net effect: no change while the map has room. Once it is full, a new key is inserted by evicting an old one, instead of a lookup + failed update + lookup every time. The benchmark never filled the map, so S4 was inactive there.

#### S5 example: statsnoop

Original: a 304 B event is zeroed on the stack, filled in, then copied into the per-CPU perf buffer.
```c
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} events SEC(".maps");

	struct event event = {};                        /* 304 B memset */
	...
	event.pid = pid;
	event.ts_ns = bpf_ktime_get_ns();
	...
	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU,
			      &event, sizeof(event));   /* 304 B copy */
```
Optimized: the event is reserved in the ring buffer and written there directly.
```c
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->ts_ns = bpf_ktime_get_ns();
	...
	bpf_ringbuf_submit(e, 0);
```
Diff:
```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
-	__uint(key_size, sizeof(__u32));
-	__uint(value_size, sizeof(__u32));
+	__uint(type, BPF_MAP_TYPE_RINGBUF);
+	__uint(max_entries, 256 * 1024);
 } events SEC(".maps");
 ...
-	struct event event = {};
-	event.pid = pid;
-	event.ts_ns = bpf_ktime_get_ns();
+	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	if (!e)
+		return 0;
+	e->pid = bpf_get_current_pid_tgid() >> 32;
+	e->ts_ns = bpf_ktime_get_ns();
 	...
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	bpf_ringbuf_submit(e, 0);
```
Userspace side: `perf_buffer__new(...)` becomes `ring_buffer__new(...)`.
Net effect: the memset and the copy are gone. Because reserved memory is not zeroed, every byte userspace reads, padding included, must now be written explicitly. Where the event has no padding, `bpf_ringbuf_output(&events, &event, sizeof(event), 0)` is a one-line alternative (capable uses it).

### 2.3 C: Configuration and observation contract

| ID | Optimization | Why it is faster |
|---|---|---|
| **C1** | Specialize on frozen `.rodata`, so the verifier prunes unreachable modes | The default-mode path can become almost empty |
| **C2** | Remove dead writes to private state | One hash update per event |
| **C3** | Record `comm` only on first insert | One `get_current_comm` saved per sample |
| **C4** | Allow don't-care bytes to differ | Skips zeroing; one 4 B load instead of a 16 B probe read |
| **C5** | Merge two `ktime` reads in one invocation | One helper call |
| **C6** | Drop a duplicate filter at exit | One cgroup helper per exit |

#### C1 + C2 example: syscount `sys_enter`

Original: every syscall stamps `start[tid]`. In the default count-only mode (`measure_latency == false`), `sys_exit` never reads `start`, so these writes are dead.
```c
SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *args)
{
	u64 id = bpf_get_current_pid_tgid();
	pid_t pid = id >> 32;
	u32 tid = id;
	u64 ts;

	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	if (filter_pid && pid != filter_pid)
		return 0;
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start, &tid, &ts, 0);   /* dead unless measure_latency */
	return 0;
}
```
Optimized: one guard on a `.rodata` constant. Once `.rodata` is frozen, the verifier sees `measure_latency` as the constant `false` and prunes the rest of the body.
```c
SEC("tracepoint/raw_syscalls/sys_enter")
int sys_enter(struct trace_event_raw_sys_enter *args)
{
	u64 id, ts;
	u32 tid;

	if (!measure_latency)                         /* C1: rodata guard */
		return 0;                             /* C2: dead write removed */
	id = bpf_get_current_pid_tgid();
	if (filter_pid && (pid_t)(id >> 32) != filter_pid)
		return 0;
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return 0;
	tid = id;
	ts = bpf_ktime_get_ns();
	bpf_map_update_elem(&start, &tid, &ts, 0);
	return 0;
}
```
Diff:
```diff
-	u64 id = bpf_get_current_pid_tgid();
-	pid_t pid = id >> 32;
-	u32 tid = id;
-	u64 ts;
+	u64 id, ts;
+	u32 tid;
 
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+	if (!measure_latency)
 		return 0;
-
-	if (filter_pid && pid != filter_pid)
+	id = bpf_get_current_pid_tgid();
+	if (filter_pid && (pid_t)(id >> 32) != filter_pid)
 		return 0;
-
+	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+		return 0;
+	tid = id;
 	ts = bpf_ktime_get_ns();
 	bpf_map_update_elem(&start, &tid, &ts, 0);
```
Net effect: in the default mode, `sys_enter` drops from 2–3 helpers plus a hash update to a single return. C1 supplies the fact "`measure_latency` is false". C2 is the claim "`start` is private, and no one reads it in this mode". Neither is enough by itself. (The hoisted pid check is L4.)

C1 in the histogram tools has a second shape: the default mode uses a constant key, so a hash lookup on one shared value becomes a sharded array (C1 + S1).
```diff
 /* runqlat record(): default mode (no per-process / thread / pidns key) */
-	else
-		hkey = -1;
-	histp = bpf_map_lookup_or_try_init(&hists, &hkey, &zero);
-	...
-	__sync_fetch_and_add(&histp->slots[slot], 1);
+	if (!KEYED) {
+		u64 cpu = shard_id();
+
+		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
+		return;
+	}
```

#### C3 example: llcstat

Original: `comm` is fetched on every sample, including samples for a key that already exists.
```c
	infop = bpf_map_lookup_or_try_init(&infos, &key, &zero);
	if (!infop)
		return 0;
	if (miss)
		infop->miss += sample_period;
	else
		infop->ref += sample_period;
	bpf_get_current_comm(infop->comm, sizeof(infop->comm));   /* every sample */
```
Optimized: `comm` is fetched only when the value is first built for the `NOEXIST` insert.
```c
	infop = bpf_map_lookup_elem(&infos, &key);
	if (!infop) {
		struct llcstat_value_info init = {};

		if (miss)
			init.miss = sample_period;
		else
			init.ref = sample_period;
		bpf_get_current_comm(init.comm, sizeof(init.comm));  /* first insert only */
		if (!bpf_map_update_elem(&infos, &key, &init, BPF_NOEXIST))
			return 0;
		infop = bpf_map_lookup_elem(&infos, &key);
		if (!infop)
			return 0;
	}
	if (miss)
		infop->miss += sample_period;
	else
		infop->ref += sample_period;
```
Diff:
```diff
-	infop = bpf_map_lookup_or_try_init(&infos, &key, &zero);
-	if (!infop)
-		return 0;
+	infop = bpf_map_lookup_elem(&infos, &key);
+	if (!infop) {
+		struct llcstat_value_info init = {};
+		...
+		bpf_get_current_comm(init.comm, sizeof(init.comm));
+		if (!bpf_map_update_elem(&infos, &key, &init, BPF_NOEXIST))
+			return 0;
+		...
+	}
 	if (miss)
 		infop->miss += sample_period;
 	else
 		infop->ref += sample_period;
-	bpf_get_current_comm(infop->comm, sizeof(infop->comm));
```
Net effect: one helper call is saved per hit. The output differs only if a task renames itself (for example by `exec`) while keeping its pid: the original then shows the newest name, the optimized version the first one. The contract is "`comm` may be stale". (The lookup/insert restructuring is L6.)

#### C4 example: tcpstates (IPv4 addresses)

Original: the 16 B `saddr`/`daddr` fields are filled by copying 16 B starting at the 4 B IPv4 address. The upper 12 bytes are whatever `struct sock` fields follow it.
```c
	struct event event = {};
	...
	if (family == AF_INET) {
		bpf_probe_read_kernel(&event.saddr, sizeof(event.saddr),
				      &sk->__sk_common.skc_rcv_saddr);   /* 16 B */
		bpf_probe_read_kernel(&event.daddr, sizeof(event.daddr),
				      &sk->__sk_common.skc_daddr);       /* 16 B */
	}
```
Optimized: a 4 B load. The upper 12 bytes hold whatever the ringbuf slot contained (zero in practice for a freshly reserved slot, but nothing guarantees it).
```c
	if (family == AF_INET) {
		e->saddr = sk->__sk_common.skc_rcv_saddr;   /* 4 B */
		e->daddr = sk->__sk_common.skc_daddr;
	}
```
Diff:
```diff
 	if (family == AF_INET) {
-		bpf_probe_read_kernel(&event.saddr, sizeof(event.saddr), &sk->__sk_common.skc_rcv_saddr);
-		bpf_probe_read_kernel(&event.daddr, sizeof(event.daddr), &sk->__sk_common.skc_daddr);
+		e->saddr = sk->__sk_common.skc_rcv_saddr;
+		e->daddr = sk->__sk_common.skc_daddr;
 	}
```
Net effect: two 16 B probe reads become two 4 B loads. Bytes 4..15 of the IPv4 address differ, and userspace never prints them. The contract is "`saddr[4..16]` / `daddr[4..16]` are don't-care when `family == AF_INET`".

The statsnoop shape of C4: the original zeroes the whole 304 B event, which includes the 255 B pathname, before `bpf_probe_read_user_str`. The optimized version reserves the event in the ringbuf without zeroing it (see the S5 example). Only the bytes after the NUL differ, and userspace prints the field as a C string. The contract is "`pathname` is compared as a C string".

#### C5 example (illustrative; not applied)

Original: two clock reads on the same exit path.
```c
	delta = bpf_ktime_get_ns() - *tsp;
	...
	e->ts = bpf_ktime_get_ns();
```
Optimized:
```c
	u64 now = bpf_ktime_get_ns();

	delta = now - *tsp;
	...
	e->ts = now;
```
Diff:
```diff
-	delta = bpf_ktime_get_ns() - *tsp;
+	u64 now = bpf_ktime_get_ns();
+
+	delta = now - *tsp;
 	...
-	e->ts = bpf_ktime_get_ns();
+	e->ts = now;
```
Net effect: one helper call saved. `e->ts` is now a few ns earlier, and the contract is "a skew of this size is allowed". No tool in `optimized/` needed it: most exit paths already read the clock once.

#### C6 example: funclatency

Original: the cgroup filter runs on both entry and exit.
```c
static void entry(void)
{
	...
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return;
	...
	bpf_map_update_elem(&starts, &pid, &nsec, BPF_ANY);
}

static void exit(void)
{
	...
	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
		return;

	start = bpf_map_lookup_elem(&starts, &pid);
	if (!start)
		return;
	...
}
```
Optimized: exit relies on the fact that a stamp exists only if entry passed the filter for this same task.
```c
static __always_inline void exit(void)
{
	u64 nsec = bpf_ktime_get_ns();
	u64 *tsp, slot, delta, cpu;

	tsp = task_ts_get(&starts, false);
	if (!tsp || !*tsp)
		return;
	...
}
```
Diff:
```diff
 static void exit(void)
 {
 	...
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
-		return;
-
-	start = bpf_map_lookup_elem(&starts, &pid);
-	if (!start)
+	tsp = task_ts_get(&starts, false);
+	if (!tsp || !*tsp)
 		return;
```
Net effect: one cgroup helper is saved per exit (the switch to task storage is S3). The output differs only if the task migrates to another cgroup between entry and exit of one call. The assumption is "cgroup membership is invariant across one call". This is an X-style fact about two invocations.

### 2.4 X: Cross-invocation structure

| ID | Optimization | Why it is faster | Preconditions / pitfalls |
|---|---|---|---|
| **X1** | kprobe + kretprobe → one fexit (entry kept as an empty fentry) | Removes the intermediate HASH (update + lookup + delete). The int3 trap and return trampoline become one BPF trampoline. | Filters move from entry to exit, which is fine for pid but not for state that can change mid-call (uid, cgroup). fexit sees the argument *values* from entry, but pointed-to memory may have changed, so X1 is **not valid for fsslower** (`iocb->ki_pos` advances). Improvements over the original: no kretprobe `maxactive` misses, and no tid-keyed mispairing under recursion. |
| **X2** | Fuse an enter/exit pair that fire within one call | 3 hash ops | Differs if `sizes[tid]` already holds a pending userspace malloc. **Not used.** |
| **X3** | kprobe → fentry, tracepoint → tp_btf | Cheaper trigger. Mainly, it **enables L1** (BTF pointer args) and **S3** (object pointers for local storage). | The sets of attachable functions differ (inlining, notrace, `.isra` suffixes). tp_btf args are `TP_PROTO` args, not `TP_STRUCT` record fields. Benchmarks must state which variant was measured. |

#### X1 example: capable

Original: entry stashes the args under `pid_tgid`, and the return probe looks them up, deletes them and reads the return value.
```c
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u64);
	__type(value, struct args_t);
} start SEC(".maps");

SEC("kprobe/cap_capable")
int BPF_KPROBE(kprobe__cap_capable_entry, const struct cred *cred,
	       struct user_namespace *targ_ns, int cap, int cap_opt)
{
	/* filters: cgroup, my_pid, targ_pid */
	...
	struct args_t args = {};
	args.cap = cap;
	args.cap_opt = cap_opt;
	bpf_map_update_elem(&start, &pid_tgid, &args, 0);
	return 0;
}

SEC("kretprobe/cap_capable")
int BPF_KRETPROBE(kprobe__cap_capable_exit)
{
	pid_tgid = bpf_get_current_pid_tgid();
	ap = bpf_map_lookup_elem(&start, &pid_tgid);
	if (!ap)
		return 0;   /* missed entry */
	bpf_map_delete_elem(&start, &pid_tgid);

	struct cap_event event = {};
	event.cap = ap->cap;
	event.ret = PT_REGS_RC(ctx);
	... /* uses ap->cap_opt */
}
```
Optimized: one fexit program receives the args and the return value together. The entry name survives as an empty fentry, so the userspace attach code still finds it.
```c
SEC("fentry/cap_capable")
int BPF_PROG(kprobe__cap_capable_entry)
{
	return 0;	/* work happens in the fexit */
}

SEC("fexit/cap_capable")
int BPF_PROG(kprobe__cap_capable_exit, const struct cred *cred,
	     struct user_namespace *targ_ns, int cap, int cap_opt, int ret)
{
	/* filters: cgroup, my_pid, targ_pid (moved here from entry) */
	...
	struct cap_event event;
	event.cap = cap;
	event.ret = ret;
	... /* uses cap_opt */
}
```
Diff:
```diff
-struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	...
-} start SEC(".maps");
 
-SEC("kprobe/cap_capable")
-int BPF_KPROBE(kprobe__cap_capable_entry, const struct cred *cred, struct user_namespace *targ_ns, int cap, int cap_opt)
+SEC("fentry/cap_capable")
+int BPF_PROG(kprobe__cap_capable_entry)
+{
+	return 0;
+}
+
+SEC("fexit/cap_capable")
+int BPF_PROG(kprobe__cap_capable_exit, const struct cred *cred, struct user_namespace *targ_ns,
+	     int cap, int cap_opt, int ret)
 {
 	if (filter_cg && ...) return 0;
 	...
-	struct args_t args = {};
-	args.cap = cap;
-	args.cap_opt = cap_opt;
-	bpf_map_update_elem(&start, &pid_tgid, &args, 0);
-	return 0;
-}
-
-SEC("kretprobe/cap_capable")
-int BPF_KRETPROBE(kprobe__cap_capable_exit)
-{
-	ap = bpf_map_lookup_elem(&start, &pid_tgid);
-	if (!ap)
-		return 0;
-	bpf_map_delete_elem(&start, &pid_tgid);
-	event.cap = ap->cap;
-	event.ret = PT_REGS_RC(ctx);
+	event.cap = cap;
+	event.ret = ret;
```
Net effect: per capability check, one kprobe + one kretprobe + hash update/lookup/delete become one fexit with zero map ops. capable is the 3.52× row, though S5 contributes to that number too. Equivalence needs two facts. First, the filter inputs (cgroup, pid) are the same at entry and at exit. Second, `cap` and `cap_opt` are passed by value, so no pointed-to memory is involved.

#### X2 example (illustrative; not applied): memleak

Original: the enter probe stores the size, and the exit probe, which fires right after on the same thread, takes it back.
```c
static int gen_alloc_enter(size_t size)
{
	...
	const u32 tid = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&sizes, &tid, &size, BPF_ANY);
	return 0;
}

static int gen_alloc_exit2(void *ctx, u64 address)
{
	const u32 tid = bpf_get_current_pid_tgid();
	const u64 *size = bpf_map_lookup_elem(&sizes, &tid);
	if (!size)
		return 0;
	...
	bpf_map_delete_elem(&sizes, &tid);
	...
}
```
The kernel-allocator tracepoint handlers call the two back to back, in the same invocation:
```c
	/* memleak_kmalloc (tracepoint/kmem/kmalloc) */
	gen_alloc_enter(bytes_alloc);
	return gen_alloc_exit2(ctx, (u64)ptr);
```
Optimized (sketch): pass the size directly instead of round-tripping through `sizes[tid]`.
```c
	return gen_alloc_with_size(ctx, bytes_alloc, (u64)ptr);
```
Diff:
```diff
-	gen_alloc_enter(bytes_alloc);
-	return gen_alloc_exit2(ctx, (u64)ptr);
+	return gen_alloc_with_size(ctx, bytes_alloc, (u64)ptr);
```
Net effect: 3 hash ops per allocation saved. It was not applied because `sizes[tid]` may already hold a pending *userspace* malloc from a uprobe on the same thread, which the original would clobber and the fused version would not.

#### X3 example: slabratetop

Original: a kprobe. `cachep` is an untyped register value, so every field needs a probe read.
```c
SEC("kprobe/kmem_cache_alloc")
int BPF_KPROBE(kmem_cache_alloc, struct kmem_cache *cachep)
{
	return probe_entry(cachep);
}

static int probe_entry(struct kmem_cache *cachep)
{
	...
	const char *name = BPF_CORE_READ(cachep, name);          /* probe read */
	...
	valuep->size += BPF_CORE_READ(cachep, size);              /* probe read */
}
```
Optimized: an fentry. `cachep` is a BTF-typed pointer, so plain loads are allowed (L1).
```c
SEC("fentry/kmem_cache_alloc")
int BPF_PROG(kmem_cache_alloc, struct kmem_cache *cachep)
{
	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	return account(cachep->name, cachep->size);               /* plain loads */
}
```
Diff:
```diff
-SEC("kprobe/kmem_cache_alloc")
-int BPF_KPROBE(kmem_cache_alloc, struct kmem_cache *cachep)
+SEC("fentry/kmem_cache_alloc")
+int BPF_PROG(kmem_cache_alloc, struct kmem_cache *cachep)
 {
-	return probe_entry(cachep);
+	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
+		return 0;
+	return account(cachep->name, cachep->size);
 }
```
Net effect: the int3-based kprobe becomes a trampoline, and two probe reads become two loads. The program name is unchanged, but its *attach type* changed. That is why X3 sits in X: the ctx layout differs between the two versions, so a checker has to relate `PT_REGS_PARM1(ctx)` to `ctx[0]` before it can compare anything. `kmem_cache_alloc_noprof` (≥ 6.10) stays a kprobe with CO-RE reads.

The tcpstates shape of X3 is `tracepoint/sock/inet_sock_set_state` → `tp_btf/inet_sock_set_state`. The original reads copied record fields (`ctx->family`, `ctx->sport`, …); the new version gets the real `struct sock *sk`. That pointer is what makes `bpf_sk_storage_get(&timestamps, sk, …)` (S3) possible.

---

## 3. Effect

### 3.1 Methodology and limitations

**Metric.** Speedups come from the kernel's own `run_time_ns / run_cnt` in `bpf_prog_info`.
- Original and optimized versions are run alternately on the same workload, 5 reps × 5 s.
- Tool-level speedup is weighted by the original's event mix: Σ cnt_orig·ns_orig / Σ cnt_orig·ns_opt.
- Platform: Ubuntu 22.04, kernel 5.15.0-198, 16 cores, clang 14, libbpf 0.5.

**Results.** 40 tools measured. Geometric mean **1.57×**, median 1.44×, range 0.98×–3.52×.

### 3.2 Cleanest attributions (one optimization alone or clearly dominant)

| Program | Optimizations | ns/event: orig → opt | Saved | Speedup | Attribution |
|---|---|---:|---:|---:|---|
| cachestat | S1 only | 79 → 38 | 41 ns | **2.05×** | Removing contended atomics on 4 global counters |
| vfsstat | S1 only | 74 → 44 | 30 ns | **1.68×** | Same, on 8 global counters |
| syncsnoop | S5 only | 9481 → 6494 | ~3.0 µs | **1.46×** | perf output path → ringbuf |
| solisten | L1 + S5 | 11357 → 7801 | ~3.6 µs | **1.46×** | Mostly S5 (compare syncsnoop) |
| biopattern | L1 + L6 | 186 → 112 | 74 ns | **1.66×** | Tracepoint ctx direct loads plus one fewer map op |
| llcstat | L6 + C3 | 231 → 184 | 47 ns | **1.25×** | One `get_current_comm` and one map op per sample |
| syscount | C1 + C2 dominate (+ S1 L6 L4) | 171 → 49 | 122 ns | **3.46×** | `sys_enter` becomes a no-op in the default mode |
| capable | X1 dominates (+ L4 S5) | 1097 → 312 | 785 ns | **3.52×** | Intermediate HASH removed; the trap savings are not even counted |
| profile | L6 + L5 | 1569 → 1553 | 16 ns | 1.01× | Two `get_stackid` calls dominate the cost |
| mountsnoop | S3 + L1 | 5760 → 5730 | 30 ns | 1.01× | Path-string probe reads dominate the cost |
| klockstat | S3 + A1 + L6 | 1574 → 1611 | — | 0.98× | `get_stackid` dominates; result is within noise (0.89–1.01) |

### 3.3 Per-optimization effect

- "Programs" is the number of measured programs whose optimized version contains the tag.
- "Co-occurrence geomean" is confounded by the other optimizations in those programs (see §3.1(c)).

| ID | Cost removed per occurrence (rough) | Programs | Co-occurrence geomean (range) | Best evidence |
|---|---|---:|---|---|
| **L1** | Probe read (~10–30 ns) → direct load (~1 ns) | 24 | 1.53× (1.01–3.17) | biopattern 1.66× (with L6); filetop goes from 9 probe reads to 0 (with X3) |
| **L2** | One helper call (~10–20 ns) per duplicate | 3 | 1.66× (1.20–3.17) | runqslower, offcputime |
| **L3** | — | 0 | — | Not used |
| **L4** | Helpers skipped on filtered or default paths | 12 | 1.93× (1.02–3.52) | syscount `sys_exit`: no `pid_tgid` or cgroup call by default |
| **L5** | N/8 stores (304 B ≈ 38 stores ≈ 10–15 ns) | 4 | 2.26× (1.01–3.17) | statsnoop, runqslower (with S3/S5) |
| **L6** | 1–3 hash ops (20–60 ns each) on the miss path; one update per hit for self-copies | 19 | 1.48× (0.98–3.46) | tcptop (self-copy update), biopattern, llcstat |
| **L7** | One BPF-to-BPF call plus a runtime branch | 3 | 2.13× (2.02–2.37) | fsdist, filetop, funclatency (with S1/S3) |
| **L8** | 4096 B copy → actual name length, per new key | 1 | 2.37× | filetop (with X3/L1/L6) |
| **A1** | `lock` RMW and CAS → plain RMW | 2 | 1.01× (0.98–1.04) | futexctn, klockstat |
| **S1** | Contended `lock xadd` (tens to hundreds of ns) → plain `inc` | 16 | 1.66× (1.02–3.46) | **cachestat 2.05×, vfsstat 1.68× (S1 alone)** |
| **S2** | Key hash/compare per op (192 B → 28 B key); one lookup and one delete for merged maps | 7 | 1.60× (1.13–2.27) | biosnoop 1.69× (with S5/L1), hardiqs 1.57× |
| **S3** | Hash update + lookup + delete (~60–150 ns per entry/exit pair) → two local-storage accesses | 15 | 1.62× (0.98–3.17) | runqlat 2.24×, runqslower 3.17× (with S5) |
| **S4** | 3 wasted ops per new key, only when the map is full | 1 | 2.37× | filetop |
| **S5** | Zeroed stack copy + perf copy + perf bookkeeping | 14 | 1.74× (1.16–3.52) | **syncsnoop 1.46× (S5 alone)**; statsnoop 3.10× (with S3) |
| **C1** | The whole default-mode path (can be the entire program) | 5 | 2.01× (1.02–3.46) | **syscount 3.46×** (with C2) |
| **C2** | One map update per event | 1 | 3.46× | syscount |
| **C3** | One `get_current_comm` (~15–20 ns) per sample | 2 | 1.14× (1.04–1.25) | llcstat 1.25× (with L6) |
| **C4** | Zeroing, or a 16 B probe read | 2 | 1.97× (1.25–3.10) | statsnoop, tcpstates (with S3/S5) |
| **C5** | — | 0 | — | Not used |
| **C6** | One cgroup helper per exit (only when `filter_cg` is set) | 1 | 2.03× | funclatency (with S3/S1) |
| **X1** | HASH update + lookup + delete, plus trap cost (not measured) | 3 | 2.02× (1.36–3.52) | **capable 3.52×**, tcpconnect 1.73× |
| **X2** | — | 0 | — | Not used |
| **X3** | Trigger cost (not measured); enables L1 and S3 | 7 | 1.51× (1.25–2.37) | slabratetop 1.99×, filetop 2.37× (mostly from the L1 it enables) |

---

## 4. High-impact optimizations (≥ 1.5×): assumptions and witness-DSL gaps

### 4.1 Per-optimization assumptions and witness sketches

This section covers every optimization whose co-occurrence geomean in 3.3 is ≥ 1.5×, in the same order as that table. L6 (1.48×) falls just below the cut. L3, C5 and X2 were never used, and A1 and C3 stay below 1.5×. The number in each heading is the 3.3 co-occurrence geomean, which is confounded by the other optimizations in the same programs (see 3.1).

Each block lists:
- what the optimization needs in order to be accepted, and
- a witness sketch in the v0.2 syntax proposed in `../OPTIMIZATION_CATALOG.md` §4.2.

Some sketches also use forms that the catalog does not define: `when`, `where`, `fuse`, `invariant { … }`, `skew`, `stable` and the `kernel(...)` accessor. All sketches are design notes only; none of them passes `syntax_check.py` today.

#### L1 — direct BTF loads instead of probe reads (24 programs, 1.53×)

**Needs**
- **Nothing semantically.** A faulting BTF load zeroes its destination exactly as a failed probe read does, so both programs compute the same value from the same kernel memory.

**Witness sketch**
```
// empty: no assumption, binding or contract is needed
```

#### L2 — read a field or call a pure helper once (3 programs, 1.66×)

**Needs**
- Nothing, when the merged reads are of immutable fields (`pid`, `tgid`) or pure helpers.
- `stable`, when a *mutable* kernel field is read twice in the original and once in the optimized version (offcputime `prev->flags`, `sk_state`).

**Witness sketch**
```
assumption {
    stable kernel(prev->flags) within handle_sched_switch;   // no change between the two reads
}
```

#### L4 — hoist cheap filters, sink expensive work (12 programs, 1.93×)

**Needs**
- Nothing, as long as only pure, side-effect-free helpers move (`bpf_get_current_pid_tgid`, `bpf_current_task_under_cgroup`).
- A clock-skew allowance, when a `bpf_ktime_get_ns()` call moves relative to other work.

**Witness sketch**
```
assumption {
    skew ktime <= 1us;   // only if a ktime read changed position
}
```

#### L5 — drop redundant `= {}` zeroing (4 programs, 2.26×)

**Needs**
- Nothing, provided every byte that is later observed is overwritten. This includes struct padding in emitted events and map keys.
- If some byte is not overwritten, L5 is not valid. `dontcare` must not be used to cover padding, because those bytes would then carry stale kernel stack contents.

**Witness sketch**
```
// empty: the claim is "every observed byte is written", which the checker proves directly
```

#### L7 — `__always_inline` plus constant folding (3 programs, 2.13×)

**Needs**
- Nothing. This is a pure code-generation change.

**Witness sketch**
```
// empty
```

#### L8 — fixed-length read → `_str` read with a right-sized buffer (1 program, 2.37×)

**Needs**
- A binding for a map whose value layout changes (filetop `file_stat.filename`: 4096 B → 256 B).
- A contract that `filename` is compared as a C string: bytes up to and including the first NUL.
- `nofail` on the original 4 KB read. It can fault, crossing into an unmapped page, where the shorter string read succeeds.

**Witness sketch**
```
binding  { original.entries[k] = optimized.entries[k]; }   // value width 4096+… → 256+…
contract { cstring original.entries.filename ~ optimized.entries.filename; }
assumption { nofail bpf_probe_read_kernel; }               // original's fixed 4 KB read
```

#### S1 — per-CPU sharding (16 programs, 1.66×)

**Needs**
- A binding from the global value to the sum of the per-CPU values.
- For syscount's `comm` field, an `any` binding: any CPU's copy is acceptable.
- A single-writer argument for the plain `+=`: tracing programs do not migrate, and they do not re-enter on the same CPU for these hooks.

**Witness sketch**
```
binding {
    original.stats[k] = sum(optimized.stats[:][k]);          // .bss [cpu][k] layout
    original.data[k].count = sum(optimized.data[k].count);   // PERCPU_HASH
    original.data[k].comm  = any(optimized.data[k].comm);
}
```

#### S2 — key re-encoding and map merging (7 programs, 1.60×)

**Needs**

| Program | What the witness must say |
|---|---|
| biosnoop (merge) | One original map becomes part of a value in another, with a presence flag |
| biostacks | An injective `stackid()` key function, plus `nofail bpf_get_stackid` |
| hardiqs | A many-to-one regrouping: several irqactions can share one name |

**Witness sketch**
```
binding {
    original.infobyreq[rq] = optimized.start[rq].piddata  when optimized.start[rq].has_pid;
    original.start[rq]     = optimized.start[rq].stage    when optimized.start[rq].has_stage;
    original.hists[k]      = optimized.hists[{k.pid, stackid(k.stack), ...}];
    original.infos[{name, cpu}] = sum(optimized.infos[{p, cpu}] where name(p) = name);
}
assumption { nofail bpf_get_stackid; }
```

#### S3 — TASK_STORAGE / SK_STORAGE instead of a tid/sk-keyed HASH (15 programs, 1.62×)

**Needs**
- A binding from the original map keyed by tid to storage attached to the task that has that tid.
- An encoding rule: "absent" in the original corresponds to value 0 in the optimized storage.
- `not_full` on the original HASH.
- `private` for leftover entries belonging to tasks that have exited.

**Witness sketch**
```
binding  { original.start[tid] = optimized.start[task(tid)]; }   // 0 encodes "absent"
assumption { not_full original.start; }
contract { private original.start; }   // leftovers for dead tids
```

#### S4 — HASH → LRU_HASH (1 program, 2.37×)

**Needs**
- `not_full` on the original HASH, so that it never drops a new key.
- No eviction from the LRU. This is stronger than `not_full`, because LRU can evict before the map is full (per-CPU free lists).
- A binding that permits the map-type change.

**Witness sketch**
```
binding    { original.entries[k] = optimized.entries[k]; }   // HASH ↔ LRU_HASH
assumption {
    not_full original.entries;
    no_evict optimized.entries;
}
```

#### S5 — perf buffer → ringbuf (14 programs, 1.74×)

**Needs**
- A stream relation between the two output channels. Records are equal per invocation; cross-CPU interleaving is not compared.
- Every byte of the reserved record, padding included, is written. Reserved memory is not zeroed.
- An accepted difference in loss reporting: perf `lost_cb` has no ringbuf counterpart.

**Witness sketch**
```
contract { stream original.events ~ optimized.events unordered_across_cpu; }
```

#### C1 — specialize on frozen `.rodata` (5 programs, 2.01×)

**Needs**
- A fixed configuration, i.e. a range assumption on a `.rodata` global. The `range` form exists, but the name does not resolve today (see 4.2).
- For the histogram tools (runqlat, cpudist, biolatency, tcprtt), the specialized default mode also changes the storage, so it needs the S1 binding for the constant key `-1`.

**Witness sketch**
```
assumption { original.measure_latency in [0, 0]; }   // syscount; parses in v0.1, does not resolve (see 4.2)

// runqlat default mode (no per-process / thread / pidns key)
assumption {
    original.targ_per_process in [0, 0];
    original.targ_per_thread  in [0, 0];
    original.targ_per_pidns   in [0, 0];
}
binding { original.hists[0xffffffff].slots[s] = sum(optimized.hist_all[:][s]); }
```

#### C2 — remove dead writes to private state (1 program, 3.46×)

**Needs**
- A statement that the `start` map is private. In the default mode the optimized program never writes it, while the original does.
- The C1 configuration assumption above. `start` is dead only when `measure_latency == 0`.

**Witness sketch**
```
assumption { original.measure_latency in [0, 0]; }
contract   { private original.start; }               // v0.2 proposal
```

#### C4 — allow don't-care bytes to differ (2 programs, 1.97×)

**Needs**
- tcpstates: a byte-range don't-care on the IPv4 addresses, conditional on the address family.
- statsnoop: C-string comparison on `pathname`, since the bytes after the NUL are no longer pre-zeroed.

**Witness sketch**
```
contract {
    dontcare events.saddr[4..16] when events.family == AF_INET;   // tcpstates
    dontcare events.daddr[4..16] when events.family == AF_INET;
    cstring  events.pathname;                                      // statsnoop
}
```

#### C6 — drop a duplicate filter at exit (1 program, 2.03×)

**Needs**
- Cgroup membership does not change between entry and exit of one call.
- A state invariant on the start map: every non-zero stamp was written by a task that passed the entry filter.

**Witness sketch**
```
assumption { invariant cgroup across entry, exit; }
invariant  { optimized.starts[t] != 0  ->  under_cgroup(t, cgroup_map); }   // inductive over invocations
```

#### X1 — kprobe + kretprobe → fexit (3 programs, 2.02×)

**Needs**
- A product of the original entry and exit, compared against the single optimized fexit.
- A cross-invocation binding: what the original stores at entry equals the fexit argument.
- An invariant for every filter that moves from entry to exit.
- Arguments used by value only. The exit must not dereference argument memory that the original read at entry; this rules out fsslower.

**Witness sketch** (catalog §4.6 reserves the syntax, but there is no semantics yet)
```
fuse original.{kprobe__cap_capable_entry, kprobe__cap_capable_exit}
  into optimized.kprobe__cap_capable_exit
  with original.start[pid_tgid] = optimized.arg.{cap, cap_opt};
assumption {
    invariant pid    across kprobe__cap_capable_entry, kprobe__cap_capable_exit;
    invariant cgroup across kprobe__cap_capable_entry, kprobe__cap_capable_exit;
}
```

#### X3 — kprobe → fentry, tracepoint → tp_btf (7 programs, 1.51×)

**Needs**
- A relation between the two context layouts:
  - kprobe `pt_regs` argument registers ↔ fentry argument slots;
  - tracepoint record fields (copied in `TP_fast_assign`) ↔ `tp_btf` `TP_PROTO` arguments.
- The second relation is kernel knowledge, so it is trusted.
- The attached function exists and is not inlined on the target kernel. Otherwise the two versions trace different call sets.

**Witness sketch**
```
binding {
    original.ctx.di = optimized.ctx.arg0;                              // slabratetop: cachep
    original.ctx.family = kernel(optimized.ctx.arg0->__sk_common.skc_family);   // tcpstates
    original.ctx.sport  = ntohs(kernel(inet_sk(optimized.ctx.arg0)->inet_sport));
}
```

### 4.2 What the current DSL cannot express

Today a witness can say four things:
- a range on a top-level ctx field;
- a map binding with the same key on both sides (key and value widths may differ);
- in JSON only, a key transformed by bit operations on the original key;
- in JSON only, leaving a whole object out of the comparison.

Nothing else needed in 4.1 can be expressed. The table lists what is missing, and why.

| Cannot express | Needed by | Why not (example) |
|---|---|---|
| A fixed configuration value | C1, C2 | syscount wants `assumption { original.measure_latency in [0, 0]; }`. It parses, but lowering turns it into a path that `witness_spec.py` resolves only against ctx fields, so it fails with `no context field 'measure_latency' for this program type`. |
| Facts about helper results or kernel memory | L2, L4, S1, S2 | offcputime reads `prev->flags` twice in the original and once in the optimized version. The witness would need "read #3 = read #4", but `original.prev.flags` cannot be written: paths resolve only top-level ctx fields, and any sub-field is rejected with `sub-field access … is not supported in stage 1`. In addition, the checker names the reads `input_probe_read_kernel_v3` and `_v4`, which no expression can refer to. |
| Environment assumptions (`nofail`, `not_full`, `no_evict`) | L8, S2, S3, S4 | biostacks needs "`bpf_get_stackid` does not fail". `nofail bpf_get_stackid;` is a syntax error. The closest statement, `ignore flag of bpf_get_stackid;`, is dropped by the lowering with `has no JSON representation`. |
| Aggregation bindings (`sum`, `any`) | S1, C1 (histograms), S2 (hardiqs) | vfsstat needs `original.stats[k] = sum(optimized.stats[:][k])`. There is no `sum` in the grammar. Without it, `original.stats[k] = optimized.stats[:][k]` is skipped with `'stats' is not a map … binding skipped`, because `stats` is a `.bss` array. |
| Key functions that call a helper or read memory | S3, S2 | runqlat needs `original.start[tid] = optimized.start[task(tid)]`. In `.wit`, an index must be a plain variable, so `[task(tid)]` does not parse. In JSON, `optimized_key` can be `truncate(k, 16)` but cannot call a helper or dereference memory. |
| Field-level or conditional bindings, and presence encoded as a value | S1 (syscount), S2 (biosnoop), S3 | biosnoop needs "`infobyreq[rq]` = the `piddata` part of `start'[rq]`, only when `has_pid` is set". `value_relation` relates whole values, with no field names and no condition. runqlat needs "key absent ⟺ value 0", but a binding assumes the key is present on both sides or on neither. |
| Bindings on scalars and `.bss` globals | S1 (`.bss` layout) | `original.stats = optimized.stats` produces `scalar binding 'stats = stats' is not applied (objects still compared strictly)`. |
| Any change of map type | S1, S3, S4, S5 | syncsnoop changes `PERF_EVENT_ARRAY` to `RINGBUF`. Whatever the witness says, the result is `map_type_mismatch`, because the type check (`verify_equivalence.py:1377`) runs before any binding is read. |
| Partial observations | C2, C3, C4, L8 | tcpstates needs "`events.saddr[4..16]` is don't-care when `family == AF_INET`". `.wit` has no observation block at all. JSON can only drop the whole `events` output, which also stops comparing pid, ports and states. Similarly, llcstat cannot mark just `comm` as stale: dropping `infos` also hides the counters. |
| Stream relation between output channels | S5 | syncsnoop's original emits to `__perf_output` and the optimized version to `__ringbuf_output`. There is no statement saying the two are the same stream, so each is compared against nothing on the other side. |
| Cross-invocation facts | X1, C6 | capable's kretprobe reads `start[pid_tgid]`, which the kprobe wrote earlier. Checked alone, that lookup is a fresh symbol, so "`start[pid_tgid].cap` = fexit arg `cap`" cannot be assumed. funclatency's original exit calls the cgroup helper again; the fact that entry already passed the filter lives in another invocation. |
| Relations between different ctx types | X3 | slabratetop's kprobe reads `cachep` from `ctx->di` (`pt_regs`), and the fentry reads it from `ctx[0]`. Only same-named ctx fields are unified, and a scalar binding `original.di = optimized.arg0` is not applied. |
| Concurrency facts | S1 | vfsstat's `__atomic_add_fetch(&stats[key], 1, …)` and `stats[cpu][key]++` are both a load, add and store in the single-threaded model. "No other writer on this row" cannot be stated. The same model would also accept dropping the atomic on a value that *is* shared. |

L1, L4 (when no `ktime` moves), L5 and L7 need no statement at all. L1 and L4 still fail today, and that is the checker's memory model, not missing DSL syntax: L1 because a probe read and a direct load become different symbols, L4 because moving a probe read changes its sequence number.
