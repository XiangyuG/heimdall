# 优化详解：每类优化的例子 + 每个程序的代码 diff

本文分两部分：

- **第一部分**：README 里每个优化标签的具体含义。每个标签都说明为什么会更快，并附一段取自本目录的真实代码 diff。
- **第二部分**：逐个程序说明做了哪些优化，并附关键代码 diff。程序按测得的加速比从高到低排列，没有测量的放在最后。

文中的 diff 是**精选的关键片段**，省略了无关上下文，个别地方为了阅读方便调整过顺序。
每个程序的**完整** diff 在 `diffs/<tool>.diff`，用 `diff -u ../<tool>.bpf.c <tool>.bpf.c` 生成。

---

# 第一部分：优化标签详解

## 背景：5.15 上一个 BPF 程序的开销都花在哪

| 操作 | 大致开销（经验量级，不是本机实测） | 说明 |
|---|---|---|
| 普通 load/store、ALU | ~1 ns | JIT 成一条 x86 指令 |
| `bpf_probe_read_kernel` / `BPF_CORE_READ` 的每一跳 | ~10–25 ns | 一次 helper 调用：参数检查、`copy_from_kernel_nofault`、pagefault 保护 |
| `bpf_map_lookup_elem`（HASH） | ~20–40 ns | 计算 jhash、遍历 bucket、比较 key |
| `bpf_map_update_elem` / `delete_elem`（HASH） | ~40–100 ns | 在上面基础上还要拿 bucket 自旋锁、分配或释放元素、RCU |
| 多核争用同一 cache line 的 `__sync_fetch_and_add` | ~50–200 ns | `LOCK XADD` 加上 cache line 在核之间来回迁移 |
| `bpf_perf_event_output` | ~150–300 ns | 先在栈上构造事件，再拷进 perf buffer，还要唤醒消费者 |
| `bpf_ringbuf_reserve` + `submit` | ~50–80 ns | 直接在共享内存里写事件 |
| `bpf_get_stackid` | ~500–2000 ns | 栈回溯，无法优化掉 |

几乎所有优化都在做同一件事：**把上表下面几行的操作换成上面几行的操作**。

---

## L1：probe read 改为直接 load

**原理**：fentry/fexit、tp_btf、`bpf_get_current_task_btf()` 拿到的指针是 verifier 认识的 BTF 类型指针（`PTR_TO_BTF_ID`）。
对这种指针可以直接写 `task->exit_code`。JIT 会把它编译成一条带异常表的 `mov` 指令，开销约 1ns。
原版的 `BPF_CORE_READ(task, exit_code)` 每一跳都是一次 `bpf_probe_read_kernel` helper 调用。

**限制**：只能访问 verifier 跟踪的那个 BTF 类型*内部*的字段。
比如对 `struct sock *` 去读 `inet_sock` 的 `inet_sport`，那个字段在 `struct sock` 之外，会报 "access beyond struct"，只能继续用 probe read。
tcpstates、tcplife、tcptracer、solisten、bindsnoop 里还保留的 `BPF_CORE_READ(inet, inet_sport)` 就是这个原因。

**例子**：exitsnoop，每次进程退出省掉 3 次 probe read。
```diff
-	task = (struct task_struct *)bpf_get_current_task();
-	exit_code = BPF_CORE_READ(task, exit_code);
+	task = bpf_get_current_task_btf();
+	exit_code = task->exit_code;
 	...
-	event.start_time = BPF_CORE_READ(task, start_time);
-	event.ppid = BPF_CORE_READ(task, real_parent, tgid);     /* 两跳，2 次 helper */
+	e->start_time = task->start_time;
+	e->ppid = task->real_parent->tgid;                        /* 两条 mov */
```

tracepoint 的 ctx 也属于这一类：ctx 本身就是可以直接访问的内存。下面是 biopattern 的例子。
```diff
-		sector = BPF_CORE_READ(ctx, sector);
-		nr_sector = BPF_CORE_READ(ctx, nr_sector);
-		dev = BPF_CORE_READ(ctx, dev);
+		sector = ctx->sector;
+		nr_sector = ctx->nr_sector;
+		dev = ctx->dev;
```

## L2：消除重复读（CSE）

**原理**：同一个字段读两次就是两次 helper。编译器不会合并它们，因为 helper 调用对编译器来说是不透明的副作用。

**例子**：offcputime 原版的 `allow_record(prev)` 读了一遍 prev 的 pid/tgid/flags，接下来的记录分支又全部读了一遍。
```diff
-static bool allow_record(struct task_struct *t)
-{
-	u32 tgid = BPF_CORE_READ(t, tgid);
-	u32 pid = BPF_CORE_READ(t, pid);
-	... BPF_CORE_READ(t, flags) ...
-}
-	if (allow_record(prev)) {
-		pid = BPF_CORE_READ(prev, pid);            /* 第 2 次 */
-		i_key.key.tgid = BPF_CORE_READ(prev, tgid);/* 第 2 次 */
-		if (BPF_CORE_READ(prev, flags) & PF_KTHREAD)/* 第 2 次 */
+	u32 pid = prev->pid, tgid = prev->tgid, flags = prev->flags;   /* 各读一次，而且是直接 load */
+	if (allow(tgid, pid, flags, ...)) {
```

## L4：便宜的过滤条件放到前面

**原理**：`&&`/`if` 的顺序决定了被过滤掉的事件要付多少代价。
rodata 常量和 ctx 字段的检查几乎是免费的，`bpf_current_task_under_cgroup`、probe read、ktime 这些都要调 helper。

**例子**：cpudist 原版先做 4 次 probe read 和一次 ktime，然后才检查 cgroup。
```diff
-	u32 prev_tgid = BPF_CORE_READ(prev, tgid), prev_pid = BPF_CORE_READ(prev, pid);
-	u32 tgid = BPF_CORE_READ(next, tgid), pid = BPF_CORE_READ(next, pid);
-	u64 ts = bpf_ktime_get_ns();
 	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
 		return 0;
+	ts = bpf_ktime_get_ns();
```
syscount 的 sys_exit 也是这样：`args->id == -1`、`filter_failed`、`filter_errno` 这些 ctx 和 rodata 检查被挪到了 cgroup helper 前面。

## L5：去掉不必要的清零

**原理**：`struct event event = {};` 会编译成一串 store，304B 的结构就是 38 条 8 字节 store。
如果后面每个字段都会写到，并且结构里没有 padding，这一步就是纯浪费。
（注意：有 padding 的结构*必须*清零，否则会把未初始化的栈内容泄漏给用户态，verifier 也可能拒绝。所以很多 ringbuf 事件仍然保留了 `memset`。）

**例子**：profile 的 28 字节 key 没有 padding，所有字段都会被写到。
```diff
-	struct key_t key = {};
+	struct key_t key;
```

## L6：精简 map 操作

**原理**：libbpf-tools 常用的 `bpf_map_lookup_or_try_init(map, key, &zero)` 在未命中时要做 lookup、update(zero)、再 lookup，然后才用原子加写第一个样本。
优化版先 lookup，未命中时**直接把带着第一个样本的最终值**用一次 `BPF_NOEXIST` 插进去。插入失败（并发下别人先插了）才退回到 lookup+add。
另一类是删掉把值写回自身的 update：`lookup` 返回的就是 map 里元素的指针，原地修改已经生效了。

**例子 1**：tcptop。原版原地加完以后，又用 `update(BPF_EXIST)` 把同一个值写回去，多拿一次 bucket 锁，多拷贝 24 字节。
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
-		bpf_map_update_elem(&ip_map, &ip_key, trafficp, BPF_EXIST);   /* 写回自己：多余 */
+		return 0;
 	}
```

**例子 2**：slabratetop 的未命中路径从「插入 0、再 lookup、再 probe read 到 map 里」变成一次插入完整值。
```diff
-	valuep = bpf_map_lookup_elem(&slab_entries, &name);
-	if (!valuep) {
-		bpf_map_update_elem(&slab_entries, &name, &slab_zero_value, BPF_ANY);
-		valuep = bpf_map_lookup_elem(&slab_entries, &name);
-		if (!valuep)
-			return 0;
-		bpf_probe_read_kernel(&valuep->name, sizeof(valuep->name), name);
-	}
-	valuep->count++;
-	valuep->size += BPF_CORE_READ(cachep, size);
+	struct slabrate_info *v = bpf_map_lookup_elem(&slab_entries, &name);
+	if (v) { v->count++; v->size += size; return 0; }            /* 命中：1 次 lookup */
+	struct slabrate_info init = { .count = 1, .size = size };
+	bpf_probe_read_kernel(init.name, sizeof(init.name), name);
+	if (!bpf_map_update_elem(&slab_entries, &name, &init, BPF_NOEXIST))
+		return 0;                                                 /* 未命中：1 次 update */
```

## L7：强制 inline 和常量折叠

**原理**：BPF 里 `static` 函数不一定会被 inline。一旦生成 BPF-to-BPF call，参数就变成了运行时值。
加上 `__always_inline` 以后，每个 SEC 程序里的 `op` 都是常量，clang 能把分支直接删掉。

**例子**：fsdist。原版 `probe_return(op)` 里有 `if (op >= F_MAX_OP) goto cleanup;`，inline 之后这个检查在编译期就消失了。
```diff
-static int probe_return(enum fs_file_op op)
+static __always_inline int probe_return(enum fs_file_op op)
 {
-	if (op >= F_MAX_OP)
-		goto cleanup;
```
另外 `log2l`（bits.bpf.h 里的循环/分支版本）全部换成了 `opt_common.bpf.h` 里分支更少的 `log2_u64`。

## L8：定长 probe read 改为 `_str` 读

**原理**：`bpf_probe_read_kernel(buf, 4096, name)` 不管文件名多长都要拷 4KB。
`bpf_probe_read_kernel_str` 拷到 NUL 就停。

**例子**：filetop。`d_name` 只是路径里的一个分量，最长 `NAME_MAX` = 255 字节。
```diff
-#define PATH_MAX	4096
-	char filename[PATH_MAX];
+#define FILENAME_LEN	(NAME_MAX + 1)
+	char filename[FILENAME_LEN];
 ...
-	dname = BPF_CORE_READ(file, f_path.dentry, d_name);
-	bpf_probe_read_kernel(buf, size, dname.name);          /* 固定拷 4096B */
+	bpf_probe_read_kernel_str(v.filename, sizeof(v.filename),
+				  file->f_path.dentry->d_name.name); /* 拷到 NUL 为止 */
```
这样 value 也从 4KB 多降到约 300B，未命中插入时的拷贝随之变小。

## S1：全局计数按 CPU 分片

**原理**：每个 CPU 对同一个 `__u64` 做 `__sync_fetch_and_add`，会让这条 cache line 在所有核之间来回迁移（false/true sharing），一次就要几十到上百 ns。
改成每个 CPU 写自己那一行，行宽 64B 对齐，就不存在争用，可以用普通 `+=`。
- **为什么普通加法是安全的**：tracing 程序运行时关闭了迁移，同一个程序在同一 CPU 上也不会重入。
- **最后一个分片**：CPU id 大于等于 `NR_SHARDS-1` 的 CPU 共用最后一个分片，所以那个分片仍然用原子加。见 `SHARD_ADD`。
- **用户态**：需要把所有 CPU 的行加起来。

两种实现方式：
- `.bss` 二维数组 `x[cpu][...]`：直接内存访问，最快。
- `PERCPU_HASH`：用在 key 不固定的场景，比如 slabratetop、biotop、bitesize、tcpsynbl、biostacks、syscount。
- 为什么不用 PERCPU_ARRAY：5.15 不会 inline 它的 lookup，每次都是一次 helper 调用。

**例子**：vfsstat。
```diff
-__u64 stats[S_MAXSTAT] = {};
+__u64 stats[MAX_CPUS][S_MAXSTAT] __attribute__((aligned(64))) = {};   /* 每 CPU 一个 64B 行 */
 ...
-	__atomic_add_fetch(&stats[key], 1, __ATOMIC_RELAXED);              /* LOCK XADD，跨核争用 */
+	__u32 cpu = bpf_get_smp_processor_id();
+	if (cpu < MAX_CPUS)
+		stats[cpu][key]++;                                         /* 普通 inc，本地 cache line */
```

公共 helper（`opt_common.bpf.h`）：
```c
static __always_inline __u64 shard_id(void)
{
	__u64 cpu = bpf_get_smp_processor_id();
	if (cpu > NR_SHARDS - 1)
		cpu = NR_SHARDS - 1;
	asm volatile("%0 &= 0xff" : "+r"(cpu));   /* 让 verifier 在真正做索引的寄存器上看到上界 */
	return cpu;
}
#define SHARD_ADD(cpu, lval, v) \
	do { if ((cpu) < NR_SHARDS - 1) (lval) += (v); else __sync_fetch_and_add(&(lval), (v)); } while (0)
```

## S2：key 重编码，或合并私有 map

**原理**：hash map 的开销跟 key 长度成正比，hash 计算和 memcmp 都是。
两个用同一个 key 的私有 map 可以合成一个，删除也只用做一次。

**例子 1**（合并）：biosnoop 的 `infobyreq` 和 `start` 都以 `struct request *` 为 key，完成时都要删除。
合并以后，完成路径从 2 次 lookup + 2 次 delete 变成 1 + 1。
```diff
-struct piddata { char comm[TASK_COMM_LEN]; u32 pid; };
-struct { ... __type(key, struct request *); __type(value, struct piddata); } infobyreq SEC(".maps");
-struct stage { u64 insert; u64 issue; __u32 dev; };
+struct reqinfo {
+	char comm[TASK_COMM_LEN];  u32 pid;  u32 has_pid;   /* 原 piddata */
+	u64 insert;  u64 issue;  u32 dev;    u32 has_stage; /* 原 stage */
+};
 ...
-	stagep = bpf_map_lookup_elem(&start, &rq);
-	piddatap = bpf_map_lookup_elem(&infobyreq, &rq);
+	ri = bpf_map_lookup_elem(&start, &rq);
 ...
 	bpf_map_delete_elem(&start, &rq);
-	bpf_map_delete_elem(&infobyreq, &rq);
```

**例子 2**（缩短 key）：biostacks 的 hist key 里原本直接放了 160 字节的内核栈。
改成 `STACK_TRACE` map 里的 4 字节 stackid 以后，key 从 192B 降到 28B。
```diff
 struct rqinfo {
 	__u32 pid;
-	int kern_stack_size;
-	__u64 kern_stack[MAX_STACK];
+	__s32 stack_id;
 	char comm[TASK_COMM_LEN];
 ...
-	i_rqinfop->rqinfo.kern_stack_size =
-		bpf_get_stack(ctx, i_rqinfop->rqinfo.kern_stack, sizeof(...), 0);
+	i_rqinfop->rqinfo.stack_id =
+		bpf_get_stackid(ctx, &stack_traces, BPF_F_FAST_STACK_CMP);
```

**例子 3**（换 key 的含义）：hardiqs 的 key 从 `{name[32], cpu}` 改成 `{irqaction 指针, cpu}`。
这样热路径上不再需要 `probe_read_kernel_str` 读 name，name 只在第一次插入时拷进 value。

## S3：用 TASK_STORAGE / SK_STORAGE 代替 tid/sk 为 key 的 HASH

**原理**：「entry 处记下时间戳，exit 处取出并删除」是 libbpf-tools 里最常见的模式。用 HASH 实现时，每对事件的代价是：
- update：jhash、bucket 锁、分配元素；
- lookup：jhash、遍历 bucket；
- delete：bucket 锁、RCU 释放。

task/sk local storage 的数据直接挂在 `task_struct`/`sock` 上：
- 一次 `bpf_task_storage_get` 只是在该 task 的一个很短的链表里找本 map 的槽位；
- 不需要 hash，也不需要锁（取已存在的槽位时）；
- 不用删除：消费时写 0 就行，下次 create 会复用这个槽位；
- task/sock 销毁时，存储会自动释放。

需要 5.11 及以上内核，而且要有 BTF 指针（tp_btf/fentry/`get_current_task_btf`）。所以 raw_tp/kprobe 回退路径保留了原来的 HASH，重命名为 `*_raw`。

**例子**：runqlat。sched_switch 每次都要查 next 的入队时间。
```diff
-struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, MAX_ENTRIES);
-	__type(key, u32);
-	__type(value, u64);
-} start SEC(".maps");
+DEFINE_TASK_TS_MAP(start);            /* TASK_STORAGE, BPF_F_NO_PREALLOC, value = u64 */
 ...
 /* 入队（wakeup / prev 仍是 RUNNING） */
-	ts = bpf_ktime_get_ns();
-	bpf_map_update_elem(&start, &pid, &ts, BPF_ANY);
+	tsp = bpf_task_storage_get(&start, p, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	if (tsp)
+		*tsp = bpf_ktime_get_ns();
 ...
 /* 出队（sched_switch 的 next） */
-	pid = BPF_CORE_READ(next, pid);
-	tsp = bpf_map_lookup_elem(&start, &pid);
-	if (!tsp)
-		return 0;
-	delta = bpf_ktime_get_ns() - *tsp;
-	...
-cleanup:
-	bpf_map_delete_elem(&start, &pid);
+	tsp = bpf_task_storage_get(&start, next, 0, 0);
+	if (!tsp || !*tsp)
+		return 0;
+	delta = bpf_ktime_get_ns() - *tsp;
+	*tsp = 0;                                       /* "删除" = 写 0 */
```
SK_STORAGE 是同样的思路，见 tcpstates、tcplife、tcpconnlat。

## S4：HASH 改为 LRU_HASH

**原理**：普通 HASH 满了以后，每个新 key 都会走「lookup 未命中、update 失败、再 lookup 一次」，三次都白做。
LRU 满了会自动淘汰旧条目，新 key 总能插进去。

**例子**：filetop。
```diff
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_LRU_HASH);
 	__uint(max_entries, MAX_ENTRIES);
 	__type(key, struct file_id);
```
可观察的差别：表满以后，原版会丢掉新文件，LRU 会淘汰旧文件。filetop 每个周期都会清表，所以平时看不出区别。

## S5：perf buffer 改为 ringbuf，并原地构造事件

**原理**：`bpf_perf_event_output` 的代价包括三部分：
- 先在栈上构造事件，通常还带一次 `= {}` 清零；
- 把事件拷进 per-CPU 的 perf buffer；
- 维护 perf 的头指针，以及唤醒逻辑。

`bpf_ringbuf_reserve` 直接返回共享缓冲区里的一块内存，事件**原地**写进去以后 submit 就完成了，没有栈上的副本，也没有那次拷贝。
用户态要把 `perf_buffer__new` 换成 `ring_buffer__new`。需要 5.8 及以上内核。

**例子**：statsnoop。原版每次 stat 都要清零 304 字节的栈事件，再整块拷进 perf buffer。
```diff
-struct {
-	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
-	__uint(key_size, sizeof(__u32));
-	__uint(value_size, sizeof(__u32));
-} events SEC(".maps");
+struct {
+	__uint(type, BPF_MAP_TYPE_RINGBUF);
+	__uint(max_entries, 256 * 1024);
+} events SEC(".maps");
 ...
-	struct event event = {};                       /* 304B 清零 */
-	event.pid = pid;
-	...
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));  /* 304B 拷贝 */
+	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	if (!e)
+		return 0;
+	e->pid = bpf_get_current_pid_tgid() >> 32;     /* 直接写进 ringbuf */
+	...
+	bpf_ringbuf_submit(e, 0);
```
如果事件已经在 map value 里（execsnoop、solisten 的 kretprobe 路径、sigsnoop 的 syscall 路径），就用 `bpf_ringbuf_output` 一次性拷出。

## C1：按 rodata 配置特化

**原理**：`const volatile` 变量在加载前由用户态写好，加载时被冻结。verifier 把它们当作常量，会把走不到的分支整个剪掉。
利用这一点，可以给**默认模式**单独写一条非常短的快速路径。

**例子 1**：syscount 默认只计数、不测延迟。原版的 sys_enter 却在**每一次 syscall** 都写一次 `start` hash，而这个值根本没人读。
```diff
 SEC("tracepoint/raw_syscalls/sys_enter")
 int sys_enter(struct trace_event_raw_sys_enter *args)
 {
-	u64 id = bpf_get_current_pid_tgid();
-	...
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
-		return 0;
-	...
-	ts = bpf_ktime_get_ns();
-	bpf_map_update_elem(&start, &tid, &ts, 0);       /* 默认模式下是死写 */
+	if (!measure_latency)
+		return 0;                                   /* 默认模式：整个程序约等于空 */
```
这条同时也是 **C2**：删掉了对私有状态的死写。

**例子 2**：runqlat、cpudist、biolatency、tcprtt 在默认模式下，直方图 key 是常量（-1 或 `{0}`）。
所有 CPU 都在抢同一个 hash value 做原子加。特化以后改走按 CPU 分片的 `.bss` 直方图 `hist_all[cpu]`，见 S1。
```diff
-	else
-		hkey = -1;
-	histp = bpf_map_lookup_or_try_init(&hists, &hkey, &zero);
-	...
-	__sync_fetch_and_add(&histp->slots[slot], 1);
+	if (!KEYED) {                              /* rodata 决定，verifier 剪枝 */
+		u64 cpu = shard_id();
+		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
+		return;
+	}
```

## C2：删除私有状态上的死写

见上面 syscount 的例子。另一个例子是 cpudist 原版的 `start` 从来不删除，下一次 switch 会直接覆盖它。
优化版在 TASK_STORAGE 里也同样不删除，没有引入额外的写。

## C3：comm 只在插入时记录

**原理**：原版在每个样本上都调一次 `bpf_get_current_comm` 写进 value，但同一个 key 对应的 comm 几乎不会变。
改成只在 key 第一次插入时写。
**可观察的差别**：进程 exec 或改名以后 pid 不变的话，显示的是旧名字。

**例子**：llcstat。
```diff
-	infop = bpf_map_lookup_or_try_init(&infos, &key, &zero);
-	...
-	bpf_get_current_comm(infop->comm, sizeof(infop->comm));   /* 每个样本都写 */
+	infop = bpf_map_lookup_elem(&infos, &key);
+	if (!infop) {
+		struct llcstat_value_info init = {};
+		...
+		bpf_get_current_comm(init.comm, sizeof(init.comm));   /* 只在插入时写 */
+		if (!bpf_map_update_elem(&infos, &key, &init, BPF_NOEXIST))
+			return 0;
```

## C4：允许 don't-care 字节不同

**原理**：用户态只按 C 字符串打印的字段，NUL 之后的字节不影响输出。
只打印前 4 字节的 IPv4 地址字段，高 12 字节也不影响输出。放宽对这些字节的要求，就可以省掉清零。

**例子 1**：statsnoop 的 255 字节 pathname 不再预先清零。`bpf_probe_read_user_str` 一定会写 NUL 终止符，失败时会把整个 buffer 清零。
NUL 之后可能残留 ringbuf 里上一条记录的字节，但绝不会是内核内存。

**例子 2**：tcpstates 的 IPv4 地址。原版从 `skc_rcv_saddr` 开始拷 16 字节，后 12 字节其实是 `struct sock` 里相邻的字段（hash、端口等），是越界读到的垃圾。优化版只写 4 字节，其余填 0。
```diff
-		bpf_probe_read_kernel(&event.saddr, sizeof(event.saddr), &sk->__sk_common.skc_rcv_saddr);  /* 16B */
+		e->saddr = sk->__sk_common.skc_rcv_saddr;                                               /* 4B + 0 */
```

## C6：删掉 exit 处重复的过滤

**原理**：只要 entry 已经按 cgroup 过滤过，并且时间戳只在通过过滤时才写入，exit 时「有没有时间戳」本身就说明了是否通过过滤。
唯一的差别出现在 task 在一次函数调用中途被迁移到别的 cgroup 时。

**例子**：funclatency。
```diff
 static void exit(void)
 {
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
-		return;
-	start = bpf_map_lookup_elem(&starts, &pid);
+	tsp = task_ts_get(&starts, false);
+	if (!tsp || !*tsp)
+		return;
```

## T0：单写者场景不用原子操作

（README 的标签表里没有单列这一项，它出现在 futexctn 和 klockstat 里。）

**原理**：如果 key 里包含线程自己的 id（per-thread 模式），这个 value 永远只有一个线程在写，而一个线程同一时刻只会在一个 CPU 上运行，所以原子操作没有意义。

**例子**：futexctn 在 per-thread 模式下，把 3 次原子加、2 次原子读、2 次 CAS 换成了普通读写。
```diff
-	__sync_fetch_and_add(&histp->slots[slot], 1);
-	__sync_fetch_and_add(&histp->contended, 1);
-	__sync_fetch_and_add(&histp->total_elapsed, delta);
-	min = __sync_fetch_and_add(&histp->min, 0);
-	if (!min || min > delta)
-		__sync_val_compare_and_swap(&histp->min, min, delta);
-	...
+	if (!targ_summary) {           /* 单写者：本线程 */
+		histp->slots[slot]++;
+		histp->contended++;
+		histp->total_elapsed += delta;
+		if (!histp->min || histp->min > delta)
+			histp->min = delta;
+		if (histp->max < delta)
+			histp->max = delta;
+	} else {                       /* summary 模式下多个线程共享 key，保留原子操作 */
```

## X1：kprobe+kretprobe 合并成一个 fexit

**原理**：原版需要 entry 和 exit 两个程序，因为 kretprobe 拿不到参数。entry 把参数存进 `tid -> args` 的 HASH，exit 再取出来并删除。
fexit 能**同时看到所有参数和返回值**，于是：
- 中间那张 HASH 的 update、lookup、delete 全部可以去掉；
- kprobe 的 int3 trap 加 kretprobe 的 trampoline 被一个 BPF trampoline 代替。

这部分节省 ns/run 里看不到，因为 bpf_stats 不统计 trap 本身的开销，所以实际收益比表里的数字更大。

为了让程序集合保持不变，entry 程序的名字保留下来，变成一个空的 fentry。用户态可以不挂它。

**例子**：capable。
```diff
-struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, 10240);
-	__type(key, u64);
-	__type(value, struct args_t);
-} start SEC(".maps");
-
-SEC("kprobe/cap_capable")
-int BPF_KPROBE(kprobe__cap_capable_entry, const struct cred *cred, struct user_namespace *targ_ns, int cap, int cap_opt)
-{
-	... filters ...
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
+SEC("fentry/cap_capable")
+int BPF_PROG(kprobe__cap_capable_entry)
+{
+	return 0;	/* work happens in the fexit */
+}
+
+SEC("fexit/cap_capable")
+int BPF_PROG(kprobe__cap_capable_exit, const struct cred *cred, struct user_namespace *targ_ns,
+	     int cap, int cap_opt, int ret)
+{
+	... filters（原来在 entry 里） ...
+	event.cap = cap;              /* 参数直接可用 */
+	event.ret = ret;              /* 返回值也直接可用 */
```
**注意**：过滤条件从 entry 挪到了 exit。pid、cgroup 是同一个 task，结果相同。
但 execsnoop 的 uid 过滤**没有**这样挪，因为 setuid exec 会在中途改变 uid。

## X3：kprobe/tracepoint 改为 fentry/tp_btf

**原理**：
- fentry 用 BPF trampoline 代替 kprobe 的 int3 trap，触发成本低得多。
- 更重要的是参数变成了 BTF 指针，所以可以叠加 L1，把所有 probe read 换成直接 load。
- tp_btf 相对经典 tracepoint 的好处是：拿到的是原始的 `struct sock *`/`struct task_struct *`，而不是内核已经 `memcpy` 好的 record。这样还能用 SK_STORAGE/TASK_STORAGE，可以叠加 S3。

**例子**：slabratetop，每次 slab 分配省掉 2 次 probe read 和一次 int3。
```diff
-SEC("kprobe/kmem_cache_alloc")
-int BPF_KPROBE(kmem_cache_alloc, struct kmem_cache *cachep)
+SEC("fentry/kmem_cache_alloc")
+int BPF_PROG(kmem_cache_alloc, struct kmem_cache *cachep)
 {
-	const char *name = BPF_CORE_READ(cachep, name);
-	... BPF_CORE_READ(cachep, size) ...
+	return account(cachep->name, cachep->size);
```
**例子**：tcpstates/tcplife 从 `tracepoint/sock/inet_sock_set_state` 改成 `tp_btf/inet_sock_set_state`，参数是 `struct sock *sk`，可以直接拿来做 `bpf_sk_storage_get` 的 key。

---

# 第二部分：每个程序的优化和代码 diff

格式：**加速比**、标签、说明，然后是关键 diff。完整 diff 见 `diffs/<tool>.diff`。

## capable：3.52×　`X1 L4 S5`

- 合并成一个 fexit，去掉 `start` HASH 每次权限检查的 update、lookup、delete 三次操作。
- 输出改成 ringbuf。
- 原版还有一个小 bug：从 `start` 删掉 `ap` 之后还继续读 `ap->cap_opt`，这是 use-after-delete。合并以后自然不存在了。
- 完整 diff 见 X1 的例子。下面补上输出部分：

```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
-	__uint(key_size, sizeof(__u32));
-	__uint(value_size, sizeof(__u32));
+	__uint(type, BPF_MAP_TYPE_RINGBUF);
+	__uint(max_entries, 256 * 1024);
 } events SEC(".maps");
 ...
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	bpf_ringbuf_output(&events, &event, sizeof(event), 0);   /* 44B，没有 padding */
```

## syscount：3.46×　`C1 C2 S1 L6 L4`

- 默认模式不测延迟，sys_enter 直接 `return 0`，不再每次 syscall 都写一次 hash（C1+C2）。
- `data` 改成 PERCPU_HASH，用普通 `++` 代替原子操作（S1）。
- sys_exit 里先做 ctx 和 rodata 检查，再调 `get_pid_tgid` 和 cgroup helper（L4）。
- 未命中时一次 NOEXIST 插入（L6）。

```diff
 SEC("tracepoint/raw_syscalls/sys_enter")
 int sys_enter(struct trace_event_raw_sys_enter *args)
 {
-	u64 id = bpf_get_current_pid_tgid();
-	pid_t pid = id >> 32;
-	u32 tid = id;
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+	if (!measure_latency)
 		return 0;
-	if (filter_pid && pid != filter_pid)
+	id = bpf_get_current_pid_tgid();
+	if (filter_pid && (pid_t)(id >> 32) != filter_pid)
 		return 0;
+	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+		return 0;
 	ts = bpf_ktime_get_ns();
 	bpf_map_update_elem(&start, &tid, &ts, 0);
```
```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
 	__uint(max_entries, MAX_ENTRIES);
 	__type(key, u32);
 	__type(value, struct data_t);
 } data SEC(".maps");
 ...
 SEC("tracepoint/raw_syscalls/sys_exit")
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))   /* 原版第一件事就调 helper */
-		return 0;
-	u64 id = bpf_get_current_pid_tgid();
-	if (args->id == -1)
+	long sysid = args->id;
+	if (sysid == -1)                                                   /* 先做 ctx/rodata 检查 */
 		return 0;
 	if (filter_failed && args->ret >= 0) return 0;
 	if (filter_errno && args->ret != -filter_errno) return 0;
+	if (filter_pid || count_by_process || measure_latency) { id = bpf_get_current_pid_tgid(); ... }
+	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+		return 0;
 ...
-	val = bpf_map_lookup_or_try_init(&data, &key, &zero);
-	if (val) {
-		__sync_fetch_and_add(&val->count, 1);
-		if (measure_latency)
-			__sync_fetch_and_add(&val->total_ns, lat);
+	val = bpf_map_lookup_elem(&data, &key);
+	if (!val) {
+		struct data_t init = { .count = 1, .total_ns = lat };
+		if (!bpf_map_update_elem(&data, &key, &init, BPF_NOEXIST)) ...
+	}
+	val->count++;                       /* per-CPU value，普通加法 */
+	if (measure_latency)
+		val->total_ns += lat;
```

## runqslower：3.17×　`S3 S5 L1 L2 L5`

- `start` 改成 TASK_STORAGE，直接以 tracepoint 给的 BTF task 指针为 key（S3）。
- perf 改成 ringbuf，48B 事件原地写入（S5+L5）。
- tp_btf 上 pid、tgid、`__state` 直接 load；两个 comm 用 16 字节的直接拷贝代替 `probe_read_kernel_str`（L1）。kernel 会把 comm 用 NUL 填满，所以结果和原版一样。
- raw_tp 回退路径保留原来的 HASH（`start_raw`）。

```diff
-struct { __uint(type, BPF_MAP_TYPE_HASH); ... } start SEC(".maps");
+DEFINE_TASK_TS_MAP(start);
 ...
 SEC("tp_btf/sched_switch")
 int BPF_PROG(sched_switch, bool preempt, struct task_struct *prev, struct task_struct *next)
 {
-	return handle_switch(ctx, prev, next);
-  /* handle_switch: */
-	struct event event = {};
-	char comm[TASK_COMM_LEN] = {};
-	if (get_task_state(prev) == TASK_RUNNING) { ... trace_enqueue(BPF_CORE_READ(prev, tgid), BPF_CORE_READ(prev, pid), comm); }
-	pid = BPF_CORE_READ(next, pid);
-	tsp = bpf_map_lookup_elem(&start, &pid);
-	...
-	event.prev_pid = BPF_CORE_READ(prev, pid);
-	bpf_probe_read_kernel_str(&event.task, sizeof(event.task), next->comm);
-	bpf_probe_read_kernel_str(&event.prev_task, sizeof(event.prev_task), prev->comm);
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
-	bpf_map_delete_elem(&start, &pid);
+	if (task_state_btf(prev) == TASK_RUNNING)
+		enqueue_btf(prev);                         /* bpf_task_storage_get(..., F_CREATE) */
+	tsp = bpf_task_storage_get(&start, next, 0, 0);
+	if (!tsp || !*tsp)
+		return 0;
+	delta_us = (bpf_ktime_get_ns() - *tsp) / 1000;
+	if (min_us && delta_us <= min_us)
+		return 0;
+	*tsp = 0;
+	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	e->pid = next->pid;  e->prev_pid = prev->pid;  e->delta_us = delta_us;
+	__builtin_memcpy(e->task, next->comm, TASK_COMM_LEN);
+	__builtin_memcpy(e->prev_task, prev->comm, TASK_COMM_LEN);
+	bpf_ringbuf_submit(e, 0);
```

## statsnoop：3.10×　`S3 S5 L5 C4 L4`

- `values` 改成 TASK_STORAGE。exit 时把 `type` 清成 0 就算消费掉了，不需要 delete（S3）。
- ringbuf 原地写，省掉每次 304B 的清零和拷贝（S5+L5）。
- pathname 在 NUL 之后的字节不清零（C4）。
- 12 个 SEC 函数用宏生成，这只是代码整理，不影响性能。

```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, MAX_ENTRIES);
-	__type(key, __u32);
+	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
+	__uint(map_flags, BPF_F_NO_PREALLOC);
+	__type(key, int);
 	__type(value, struct value);
 } values SEC(".maps");
 ...
 /* entry */
-	struct value value = {};
-	value.fd = fd; value.dirfd = dirfd; value.pathname = pathname; value.type = type;
-	bpf_map_update_elem(&values, &tid, &value, BPF_ANY);
+	v = bpf_task_storage_get(&values, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	v->fd = fd; v->dirfd = dirfd; v->pathname = pathname; v->type = type;
 /* exit */
-	pvalue = bpf_map_lookup_elem(&values, &tid);
-	if (!pvalue) return 0;
-	struct event event = {};                                   /* 304B */
-	...
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
-	bpf_map_delete_elem(&values, &tid);
+	v = bpf_task_storage_get(&values, bpf_get_current_task_btf(), 0, 0);
+	if (!v || !v->type) return 0;
+	type = v->type;
+	v->type = 0;                                               /* 消费 */
+	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	...
+	bpf_probe_read_user_str(e->pathname, sizeof(e->pathname), v->pathname);
+	bpf_ringbuf_submit(e, 0);
```

## fsslower：2.61×　`S3 S5 L1 L4 L5`

- `starts` 改成 TASK_STORAGE（S3）。
- ringbuf 原地写，只给两个字符串字段清零，共 48B，6 次 store（S5+L5）。
- fexit 直接从被跟踪函数的参数 `iocb->ki_filp` 或 `file` 拿到 file，`f_path.dentry->d_name.name` 两跳都是直接 load。原版要从 map 里取出 fp，再做 3 次 probe read（L1）。
- 先判断 `min_lat_ns`，再 reserve（L4）。

```diff
-static int probe_exit(void *ctx, enum fs_file_op op, ssize_t size)
+static __always_inline int probe_exit(enum fs_file_op op, ssize_t size, struct file *btf_fp, const bool use_btf)
 {
-	datap = bpf_map_lookup_elem(&starts, &tid);
-	if (!datap) return 0;
-	bpf_map_delete_elem(&starts, &tid);
+	d = bpf_task_storage_get(&starts, bpf_get_current_task_btf(), 0, 0);
+	if (!d || !d->ts) return 0;
 	end_ns = bpf_ktime_get_ns();
-	delta_ns = end_ns - datap->ts;
+	delta_ns = end_ns - d->ts;
+	d->ts = 0;
 	if (delta_ns <= min_lat_ns)
 		return 0;
-	struct event event = {};
-	fp = datap->fp;
-	dentry = BPF_CORE_READ(fp, f_path.dentry);
-	file_name = BPF_CORE_READ(dentry, d_name.name);
-	bpf_probe_read_kernel_str(&event.file, sizeof(event.file), file_name);
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	...
+	if (use_btf)
+		file_name = btf_fp->f_path.dentry->d_name.name;   /* 两次直接 load */
+	else
+		file_name = BPF_CORE_READ(fp, f_path.dentry, d_name.name);
+	__builtin_memset(e->file, 0, sizeof(e->file) + sizeof(e->task));
+	bpf_probe_read_kernel_str(e->file, sizeof(e->file), file_name);
+	bpf_ringbuf_submit(e, 0);
 ...
 SEC("fexit/dummy_file_read")
 int BPF_PROG(file_read_fexit, struct kiocb *iocb, struct iov_iter *to, ssize_t ret)
 {
-	return probe_exit(ctx, F_READ, ret);
+	return probe_exit(F_READ, ret, iocb->ki_filp, true);
 }
```

## filetop：2.37×　`X3 L1 L4 S4 L8 L6 L7`

- kprobe 改成 fentry。inode 的 4 个字段直接 load，命中路径上没有任何 probe read；原版有 9 次（X3+L1）。
- 改用 LRU（S4）。
- filename 改成 256B 的 `_str` 读，原版是 4KB 的定长读（L8）。
- 未命中时一次 NOEXIST 插入（L6）。

```diff
-SEC("kprobe/vfs_read")
-int BPF_KPROBE(vfs_read_entry, struct file *file, char *buf, size_t count, loff_t *pos)
+SEC("fentry/vfs_read")
+int BPF_PROG(vfs_read_entry, struct file *file, char *buf, size_t count, loff_t *pos)
 ...
-	mode = BPF_CORE_READ(file, f_inode, i_mode);
+	inode = file->f_inode;
+	mode = inode->i_mode;
 	if (regular_file_only && !S_ISREG(mode))
 		return 0;
-	key.dev = BPF_CORE_READ(file, f_inode, i_sb, s_dev);
-	key.rdev = BPF_CORE_READ(file, f_inode, i_rdev);
-	key.inode = BPF_CORE_READ(file, f_inode, i_ino);
+	struct file_id key = {
+		.inode = inode->i_ino,
+		.dev = inode->i_sb->s_dev,
+		.rdev = inode->i_rdev,
+		.pid = pid, .tid = (__u32)pid_tgid,
+	};
 	valuep = bpf_map_lookup_elem(&entries, &key);
-	if (!valuep) {
-		bpf_map_update_elem(&entries, &key, &zero_value, BPF_ANY);  /* 4KB+ 的 zero value 拷贝 */
-		valuep = bpf_map_lookup_elem(&entries, &key);
-		...
-		get_file_path(file, valuep->filename, sizeof(valuep->filename)); /* probe_read 4096B */
-	}
+	if (valuep) { account(valuep, count, op); return 0; }
+	struct file_stat v = {};
+	account(&v, count, op);
+	...
+	bpf_probe_read_kernel_str(v.filename, sizeof(v.filename), file->f_path.dentry->d_name.name);
+	if (!bpf_map_update_elem(&entries, &key, &v, BPF_NOEXIST))
+		return 0;
```

## cpudist：2.27×　`L4 L1 S3 C1 S2 S1 L6`

- cgroup 过滤放到最前面，原版在它前面先做了 4 次 probe read 和一次 ktime（L4）。
- tp_btf 上直接 load（L1）。
- `start` 改成 TASK_STORAGE（S3）。
- 默认模式下直方图改为 `hist_all[cpu]` 分片（C1+S2+S1）。

```diff
-static struct hist initial_hist;
-struct { __uint(type, BPF_MAP_TYPE_HASH); ... } start SEC(".maps");
+DEFINE_TASK_TS_MAP(start);
+__u32 hist_all[NR_SHARDS][ROW] __attribute__((aligned(64))) = {};
 ...
 SEC("tp_btf/sched_switch")
-	u32 prev_tgid = BPF_CORE_READ(prev, tgid), prev_pid = BPF_CORE_READ(prev, pid);
-	u32 tgid = BPF_CORE_READ(next, tgid), pid = BPF_CORE_READ(next, pid);
-	u64 ts = bpf_ktime_get_ns();
 	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
 		return 0;
+	ts = bpf_ktime_get_ns();
-	... store_start(): bpf_map_update_elem(&start, &pid, &ts, 0);
-	... update_hist(): tsp = bpf_map_lookup_elem(&start, &pid);
+	tsp = bpf_task_storage_get(&start, in, 0, 0);
+	if (tsp && *tsp && ts >= *tsp)
+		add_sample(in, in->tgid, in->pid, ts - *tsp, true);
+	tsp = bpf_task_storage_get(&start, out, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	if (tsp)
+		*tsp = ts;
 ...
 /* add_sample */
-	id = -1;
-	histp = bpf_map_lookup_elem(&hists, &id);
-	...
-	__sync_fetch_and_add(&histp->slots[slot], 1);
+	if (!targ_per_process && !targ_per_thread) {
+		u64 cpu = shard_id();
+		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
+		return;
+	}
```

## runqlat：2.24×　`S3 L1 C1 S2 S1 L6`

- `start` 改成 TASK_STORAGE，sched_switch 上每个 task 只做一次 storage 访问（S3）。这部分 diff 见 S3 的例子。
- tp_btf 直接 load（L1）。
- 默认模式改为 `hist_all[cpu]` 分片（C1+S1）。这部分 diff 见 C1 的例子 2。
- keyed 模式下，未命中时插入的 value 已经带上 comm 和第一个样本（L6）：

```diff
-	histp = bpf_map_lookup_or_try_init(&hists, &hkey, &zero);
-	if (!histp)
-		goto cleanup;
-	if (!histp->comm[0])
-		bpf_probe_read_kernel_str(&histp->comm, sizeof(histp->comm), next->comm);
+	histp = bpf_map_lookup_elem(&hists, &hkey);
+	if (!histp) {
+		struct hist init = {};
+		init.slots[slot] = 1;
+		bpf_probe_read_kernel_str(&init.comm, sizeof(init.comm), next->comm);
+		if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
+			return;
+		histp = bpf_map_lookup_elem(&hists, &hkey);
+	}
 	__sync_fetch_and_add(&histp->slots[slot], 1);
```

## cachestat：2.05×　`S1`

3 个全局原子计数器，每次页缓存访问都会碰到，改成每 CPU 一个 64B 行。`mark_buffer_dirty` 的两次更新落在同一行里。

```diff
-__s64 total = 0;
-__s64 misses = 0;
-__u64 mbd = 0;
+struct cstat {
+	__s64 total;
+	__s64 misses;
+	__u64 mbd;
+	__u64 pad[5];              /* 补齐到 64B */
+};
+struct cstat stats[NR_SHARDS] __attribute__((aligned(64))) = {};
+#define ADD(field, v) ({ __u64 c = shard_id(); SHARD_ADD(c, stats[c].field, v); 0; })
 ...
 SEC("fentry/mark_page_accessed")
-int BPF_PROG(fentry_mark_page_accessed)
-{
-	__sync_fetch_and_add(&total, 1);
-	return 0;
-}
+int BPF_PROG(fentry_mark_page_accessed) { return ADD(total, 1); }
```

## funclatency：2.03×　`S3 S1 C6 L7`

```diff
-struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, MAX_PIDS);
-	__type(key, u32);
-	__type(value, u64);
-} starts SEC(".maps");
-__u32 hist[MAX_SLOTS] = {};
+DEFINE_TASK_TS_MAP(starts);
+__u32 hist[NR_SHARDS][HIST_ROW] __attribute__((aligned(64))) = {};
 ...
 /* entry */
-	nsec = bpf_ktime_get_ns();
-	bpf_map_update_elem(&starts, &pid, &nsec, BPF_ANY);
+	tsp = task_ts_get(&starts, true);
+	if (tsp)
+		*tsp = bpf_ktime_get_ns();
 /* exit */
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))   /* C6：删掉 */
-		return;
-	start = bpf_map_lookup_elem(&starts, &pid);
-	if (!start) return;
-	delta = nsec - *start;
-	slot = log2l(delta);
-	__sync_fetch_and_add(&hist[slot], 1);
-	bpf_map_delete_elem(&starts, &pid);
+	tsp = task_ts_get(&starts, false);
+	if (!tsp || !*tsp) return;
+	delta = nsec - *tsp;
+	*tsp = 0;
+	slot = log2_u64(delta);
+	cpu = shard_id();
+	SHARD_ADD(cpu, hist[cpu][slot], 1);
```

## fsdist：2.02×　`S3 S1 L7`

```diff
-struct { __uint(type, BPF_MAP_TYPE_HASH); ... __type(key, __u32); __type(value, __u64); } starts SEC(".maps");
-struct hist hists[F_MAX_OP] = {};
+DEFINE_TASK_TS_MAP(starts);
+struct hist hists[NR_SHARDS][F_MAX_OP] __attribute__((aligned(64))) = {};
 ...
-static int probe_return(enum fs_file_op op)
+static __always_inline int probe_return(enum fs_file_op op)
 {
-	tsp = bpf_map_lookup_elem(&starts, &tid);
-	if (!tsp) return 0;
-	if (op >= F_MAX_OP) goto cleanup;                /* L7：inline 后常量折叠，消失 */
+	tsp = task_ts_get(&starts, false);
+	if (!tsp || !*tsp) return 0;
 	delta = (__s64)(ts - *tsp);
+	*tsp = 0;
 	...
-	__sync_fetch_and_add(&hists[op].slots[slot], 1);
-cleanup:
-	bpf_map_delete_elem(&starts, &tid);
+	cpu = shard_id();
+	SHARD_ADD(cpu, hists[cpu][op].slots[slot], 1);
```
另外，20 个 SEC 函数改用 `FS_PROBES(...)` 宏生成，只是代码整理。

## slabratetop：1.99×　`X3 L1 L4 S1 L6`

- kprobe 改成 fentry，`cachep->name/size` 直接 load（X3+L1）。这部分 diff 见 X3 的例子。
- 未命中时一次插入（L6）。这部分 diff 见 L6 的例子 2。
- pid 过滤放到所有读之前（L4）：原版先 `BPF_CORE_READ(cachep, name)`，然后才判断 pid。
- 改成 PERCPU_HASH（S1）。原版对共享 value 做非原子的 `+=`，并发下会丢计数，这样也顺带修掉了。

```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
 	__uint(max_entries, MAX_ENTRIES);
 ...
-	const char *name = BPF_CORE_READ(cachep, name);    /* 先读 */
-	if (target_pid && target_pid != pid)               /* 后过滤 */
+	if (target_pid && target_pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
+		return 0;
+	return account(cachep->name, cachep->size);
```

## tcprtt：1.81×　`L1 C1 S1`

- 用 `bpf_skc_to_tcp_sock(sk)` 拿到 BTF 类型的 `tcp_sock`，这个 helper 很便宜。之后 family、端口、地址、`srtt_us` 全部直接 load。原版每收到一个段最多要做 6 次 probe read。
- 默认模式改为 `hist_all[cpu]` 分片。

```diff
 SEC("fentry/tcp_rcv_established")
 int BPF_PROG(tcp_rcv, struct sock *sk)
 {
-	return handle_tcp_rcv_established(sk);
+	return rcv_btf(sk);
 }
+static __always_inline int rcv_btf(struct sock *sk)
+{
+	struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
+	struct inet_sock *inet;
+	if (!tp) return 0;
+	inet = &tp->inet_conn.icsk_inet;
+	if (targ_sport && targ_sport != inet->inet_sport) return 0;   /* 直接 load */
+	if (targ_dport && targ_dport != sk->__sk_common.skc_dport) return 0;
+	key.family = sk->__sk_common.skc_family;
+	...
+	account(&key, tp->srtt_us >> 3);
+}
 /* account: */
-	histp = bpf_map_lookup_or_try_init(&hists, &key, &zero);
-	__sync_fetch_and_add(&histp->slots[slot], 1);
+	if (!targ_laddr_hist && !targ_raddr_hist) {
+		u64 c = shard_id();
+		SHARD_ADD(c, hist_all[c].slots[slot], 1);
+		...
+		return;
+	}
```
相比之下，原版的 `handle_tcp_rcv_established` 里全是 `BPF_CORE_READ(inet, inet_sport)`、`BPF_CORE_READ(sk, __sk_common.skc_dport)` 这样的 probe read。现在 kprobe 回退路径还在用它。

## tcpconnect：1.73×　`X1 L1 S5 L6`

```diff
-struct { ... __type(key, u32); __type(value, struct sock *); } sockets SEC(".maps");
 ...
-SEC("kprobe/tcp_v4_connect")
-int BPF_KPROBE(tcp_v4_connect, struct sock *sk)
-{
-	return enter_tcp_connect(ctx, sk);   /* filters + bpf_map_update_elem(&sockets, &tid, &sk, 0) */
-}
-SEC("kretprobe/tcp_v4_connect")
-int BPF_KRETPROBE(tcp_v4_connect_ret, int ret)
-{
-	return exit_tcp_connect(ctx, ret, 4);  /* lookup sockets, ..., delete */
-}
+SEC("fentry/tcp_v4_connect")
+int BPF_PROG(tcp_v4_connect, struct sock *sk) { return 0; }
+SEC("fexit/tcp_v4_connect")
+int BPF_PROG(tcp_v4_connect_ret, struct sock *sk, struct sockaddr *uaddr, int addr_len, int ret)
+{
+	return connect_done(sk, ret, 4);
+}
 ...
-	BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num);
-	BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
+	sport = sk->__sk_common.skc_num;
+	dport = sk->__sk_common.skc_dport;
 ...
-	struct event event = {};
-	BPF_CORE_READ_INTO(&event.saddr_v4, sk, __sk_common.skc_rcv_saddr);
-	BPF_CORE_READ_INTO(&event.daddr_v4, sk, __sk_common.skc_daddr);
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	__builtin_memset(e, 0, sizeof(*e));
+	e->saddr_v4 = sk->__sk_common.skc_rcv_saddr;
+	e->daddr_v4 = sk->__sk_common.skc_daddr;
+	bpf_ringbuf_submit(e, 0);
```

## biosnoop：1.69×　`S2 S5 L1`

- `infobyreq` 和 `start` 合并成一个 map，完成路径上的 hash 操作从 4 次降到 2 次（S2）。这部分 diff 见 S2 的例子 1。
- ringbuf（S5）。
- fentry/tp_btf 上 `rq->q->elevator`、`__sector`、`__data_len`、`cmd_flags` 和 disk 的 major/minor 全部直接 load（L1）：

```diff
-	if (targ_queued && BPF_CORE_READ(rq, q, elevator)) {
-	...
-	event.sector = BPF_CORE_READ(rq, __sector);
-	event.len = BPF_CORE_READ(rq, __data_len);
-	event.cmd_flags = BPF_CORE_READ(rq, cmd_flags);
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	if (targ_queued && rq->q->elevator)
+		e->qdelta = ri->insert ? ri->issue - ri->insert : -1;
+	e->sector = rq->__sector;
+	e->len = rq->__data_len;
+	e->cmd_flags = rq->cmd_flags;
+	bpf_ringbuf_submit(e, 0);
 ...
-		struct gendisk *disk = get_disk(rq);
-		stage.dev = disk ? MKDEV(BPF_CORE_READ(disk, major), BPF_CORE_READ(disk, first_minor)) : 0;
+	dev = disk_dev_btf(get_disk_btf(rq));                  /* opt_common.bpf.h，全部直接 load */
```
- 原版的 `bpf_get_current_comm(&comm, sizeof(&comm))` 只拷 8 字节，即 7 个字符加 NUL。这个行为被原样保留，保证输出逐字节相同。

## vfsstat：1.68×　`S1`

完整 diff 见 S1 的例子。另外 16 个 SEC 函数改用 `VFS_PROBE` 宏生成。

## biopattern：1.66×　`L1 L6`（故意不做 S1）

```diff
 	} else {
 		struct trace_event_raw_block_rq_complete___x *ctx = args;
-		sector = BPF_CORE_READ(ctx, sector);
-		nr_sector = BPF_CORE_READ(ctx, nr_sector);
-		dev = BPF_CORE_READ(ctx, dev);
+		sector = ctx->sector;
+		nr_sector = ctx->nr_sector;
+		dev = ctx->dev;
 	}
-	counterp = bpf_map_lookup_or_try_init(&counters, &dev, &zero);
+	counterp = bpf_map_lookup_elem(&counters, &dev);
+	if (!counterp) {
+		/* 新 entry：原版对全 0 entry 只会设置 last_sector，不计数 */
+		struct counter init = { .last_sector = sector + nr_sector };
+		if (!bpf_map_update_elem(&counters, &dev, &init, BPF_NOEXIST))
+			return 0;
```
- 为什么不做 per-CPU：`last_sector` 表示「这次 IO 是否紧接着同一设备的上一次 IO」，这是跨事件的顺序状态，分片后结果会变。`../biopattern_op.bpf.c` 那样做是错的。
- 6.x 内核布局的分支保留了 probe read。原因是两个分支都改成直接 load 的话，clang 会把它们合并成一次带寄存器偏移的 ctx 访问，verifier 会拒绝。

## hardiqs：1.57×　`S1 S2 L6`

- `start` 从 PERCPU_ARRAY 改为 `.bss` 槽位：硬中断在同一 CPU 上不会嵌套，所以每 CPU 一个槽位就够了。
- key 从 name 改为 action 指针。

```diff
 struct irq_key {
-	char name[32];
+	__u64 action;                      /* irqaction 指针 */
 	__u32 cpu;
+	__u32 pad;
 };
 struct info {
 	...
+	char name[32];                     /* name 挪进 value，只在插入时写 */
 };
-struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1); ... } start SEC(".maps");
+struct ts_row { __u64 ts; __u64 pad[7]; };
+struct ts_row start_ts[NR_SHARDS] __attribute__((aligned(64))) = {};
 ...
 /* entry */
-	u32 key = 0;
-	bpf_map_update_elem(&start, &key, &ts, BPF_ANY);     /* helper */
+	start_ts[shard_id()].ts = bpf_ktime_get_ns();        /* 一条 store */
 /* exit */
-	tsp = bpf_map_lookup_elem(&start, &key);
-	delta = bpf_ktime_get_ns() - *tsp;
-	bpf_probe_read_kernel_str(&ikey.name, sizeof(ikey.name), BPF_CORE_READ(action, name));  /* 每次中断都读 */
-	info = bpf_map_lookup_or_try_init(&infos, &ikey, &zero);
+	delta = bpf_ktime_get_ns() - start_ts[c].ts;
+	ikey.action = (u64)action;
+	info = bpf_map_lookup_elem(&infos, &ikey);
+	if (info) { add(info, delta); return 0; }
+	struct info init = {};
+	bpf_probe_read_kernel_str(&init.name, sizeof(init.name), BPF_CORE_READ(action, name));  /* 只在新 key 时读 */
```
- 用户态需要改动：共享中断线上可能有多个 action 同名，要把同名的行合并起来。

## syncsnoop：1.46×　`S5`

```diff
-static void __syscall(struct trace_event_raw_sys_enter *ctx, enum sync_syscalls sys)
+static __always_inline void __syscall(struct trace_event_raw_sys_enter *ctx, enum sync_syscalls sys)
 {
-	struct event event = {};
-	bpf_get_current_comm(event.comm, sizeof(event.comm));
-	event.ts_us = bpf_ktime_get_ns() / 1000;
-	event.sys = sys;
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	if (!e) return;
+	__builtin_memset(e, 0, sizeof(*e));           /* 有 4B 尾部 padding，必须清零 */
+	bpf_get_current_comm(e->comm, sizeof(e->comm));
+	e->ts_us = bpf_ktime_get_ns() / 1000;
+	e->sys = sys;
+	bpf_ringbuf_submit(e, 0);
 }
 SEC("tracepoint/syscalls/sys_enter_sync")
-void tracepoint__syscalls__sys_enter_sync(...)
+int tracepoint__syscalls__sys_enter_sync(...)   /* 原版 void 返回会让 R0 未初始化 */
```

## solisten：1.46×　`L1 S5`

```diff
 SEC("fexit/inet_listen")
 int BPF_PROG(inet_listen_fexit, struct socket *sock, int backlog, int ret)
 {
-	struct event event = {};
-	fill_event(&event, sock);    /* 内部：BPF_CORE_READ(sock, sk) / skc_family / type / inet_sport / 地址 */
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
+	__builtin_memset(e, 0, sizeof(*e));
+	sk = sock->sk;
+	family = sk->__sk_common.skc_family;
+	e->proto = ((__u32)family << 16) | (__u16)sock->type;
+	e->port = bpf_ntohs(BPF_CORE_READ((struct inet_sock *)sk, inet_sport));  /* 在 struct sock 之外，只能 probe read */
+	if (family == AF_INET)
+		e->addr[0] = sk->__sk_common.skc_rcv_saddr;
+	else if (family == AF_INET6)
+		__builtin_memcpy(e->addr, &sk->__sk_common.skc_v6_rcv_saddr, 16);
+	bpf_ringbuf_submit(e, 0);
```
kretprobe 回退路径的事件本来就存在 map 里，改为用 `bpf_ringbuf_output` 输出。

## exitsnoop：1.43×　`L1 L4 S5`

L1 部分的 diff 见 L1 的例子。另外 cgroup helper 被挪到了 rodata 过滤之后：
```diff
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
-		return 0;
 	if (target_pid && target_pid != pid)
 		return 0;
 	if (trace_by_process && pid != tid)
 		return 0;
+	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+		return 0;
```

## biotop：1.42×　`X3 L1 S2 S1 L6`

- 3 个 kprobe 改成 fentry，`__data_len`、`cmd_flags` 和 disk 的 major/minor 直接 load。原版每个请求要做 5 次 probe read。
- `start` 和 `whobyreq` 合并。
- `counts` 改为 PERCPU_HASH。原版非原子的 `+=` 也会丢计数。

```diff
-struct start_req_t { __u64 ts; __u64 data_len; };
-struct who_t { __u32 pid; char name[TASK_COMM_LEN]; };
-... start SEC(".maps");  ... whobyreq SEC(".maps");
+struct reqstate {
+	__u64 ts; __u64 data_len; __u32 has_start;          /* 原 start_req_t */
+	__u32 pid; char name[TASK_COMM_LEN]; __u32 has_who; /* 原 who_t */
+	__u32 pad;
+};
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
 	...
 } counts SEC(".maps");
 ...
-SEC("kprobe/blk_mq_start_request")
-int BPF_KPROBE(blk_mq_start_request, struct request *req)
-{
-	start_req.data_len = BPF_CORE_READ(req, __data_len);
+SEC("fentry/blk_mq_start_request")
+int BPF_PROG(blk_mq_start_request, struct request *req)
+{
+	set_start(req, req->__data_len);
 ...
 /* done */
-	startp = bpf_map_lookup_elem(&start, &req);
-	cmd_flags = BPF_CORE_READ(req, cmd_flags);
-	disk = get_disk(req);
-	info.major = BPF_CORE_READ(disk, major);
-	info.minor = BPF_CORE_READ(disk, first_minor);
-	whop = bpf_map_lookup_elem(&whobyreq, &req);
-	valp = bpf_map_lookup_or_try_init(&counts, &info, &zero);
-	...
-	bpf_map_delete_elem(&start, &req);
-	bpf_map_delete_elem(&whobyreq, &req);
+	rs = bpf_map_lookup_elem(&start, &req);                 /* 1 次 lookup 拿到所有信息 */
+	struct gendisk *disk = get_disk_btf(req);
+	trace_done(req, req->cmd_flags, disk->major, disk->first_minor);
+	...
+	bpf_map_delete_elem(&start, &req);                      /* 1 次 delete */
```

## tcptracer：1.36×　`X1 X3 L1 S5`

- connect 的 kprobe+kretprobe 合并成 fexit，原理和 tcpconnect 一样。
- `tcp_close` 和 `tcp_set_state` 改成 fentry，`inet_csk_accept` 改成 fexit，并且直接 load。
- `filter_event` 不再自己读 family，改由调用方传进来，这是 L2。

```diff
-	BPF_CORE_READ_INTO(&tuple->netns, sk, __sk_common.skc_net.net, ns.inum);   /* 3 跳 */
+	tuple->netns = sk->__sk_common.skc_net.net->ns.inum;
-		BPF_CORE_READ_INTO(&tuple->saddr_v4, sk, __sk_common.skc_rcv_saddr);
+		tuple->saddr_v4 = sk->__sk_common.skc_rcv_saddr;
 ...
-SEC("kprobe/tcp_close")
-int BPF_KPROBE(entry_trace_close, struct sock *sk)
+SEC("fentry/tcp_close")
+int BPF_PROG(entry_trace_close, struct sock *sk)
 ...
-SEC("kretprobe/inet_csk_accept")
-int BPF_KRETPROBE(exit_inet_csk_accept, struct sock *sk)
+SEC("fexit/inet_csk_accept")
+int BPF_PROG(exit_inet_csk_accept, struct sock *lsk, int flags, int *err, bool kern, struct sock *sk)
 ...
-static __always_inline bool filter_event(struct sock *sk, __u32 uid, __u32 pid)
-{
-	u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
+static __always_inline bool filter_event(u16 family, __u32 uid, __u32 pid)
+{
```

## tcptop：1.26×　`L6 X3 L1 L4`

- 删掉把值写回自身的 update（L6）。这部分 diff 见 L6 的例子 1。
- kprobe 改成 fentry，5 次 probe read 改成直接 load：

```diff
-SEC("kprobe/tcp_sendmsg")
-int BPF_KPROBE(tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
+SEC("fentry/tcp_sendmsg")
+int BPF_PROG(tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size)
 ...
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))   /* L4：挪到 pid/family 过滤之后 */
-		return 0;
-	family = BPF_CORE_READ(sk, __sk_common.skc_family);
+	family = sk->__sk_common.skc_family;
-	ip_key.lport = BPF_CORE_READ(sk, __sk_common.skc_num);
-	ip_key.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
+	ip_key.lport = sk->__sk_common.skc_num;
+	ip_key.dport = bpf_ntohs(sk->__sk_common.skc_dport);
-		bpf_probe_read_kernel(&ip_key.saddr, sizeof(...), &sk->__sk_common.skc_rcv_saddr);
-		bpf_probe_read_kernel(&ip_key.daddr, sizeof(...), &sk->__sk_common.skc_daddr);
+		ip_key.saddr = sk->__sk_common.skc_rcv_saddr;
+		ip_key.daddr = sk->__sk_common.skc_daddr;
```

## tcplife：1.25×　`X3 S3 S2 S5`

- 经典 tracepoint 改成 tp_btf，参数是 `struct sock *sk`（X3）。
- `birth` 和 `idents` 两个以 sk 为 key 的 HASH 合并成一个 SK_STORAGE（S3+S2）。每次状态变化只访问一次 storage，原版最多要 2 次 lookup、2 次 update、2 次 delete。

```diff
-struct ident { __u32 pid; char comm[TASK_COMM_LEN]; };
-struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, struct sock *); __type(value, __u64); } birth SEC(".maps");
-struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, struct sock *); __type(value, struct ident); } idents SEC(".maps");
+struct sklife { __u64 birth; __u32 pid; __u32 flags; char comm[TASK_COMM_LEN]; };
+struct {
+	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
+	__uint(map_flags, BPF_F_NO_PREALLOC);
+	__type(key, int);
+	__type(value, struct sklife);
+} birth SEC(".maps");
 ...
-SEC("tracepoint/sock/inet_sock_set_state")
-int inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *args)
+SEC("tp_btf/inet_sock_set_state")
+int BPF_PROG(inet_sock_set_state, struct sock *sk, int oldstate, int newstate)
 ...
-	if (BPF_CORE_READ(args, newstate) < TCP_FIN_WAIT1) {
-		ts = bpf_ktime_get_ns();
-		bpf_map_update_elem(&birth, &sk, &ts, BPF_ANY);
-	}
-	if (... == TCP_SYN_SENT || ... == TCP_LAST_ACK) {
-		bpf_map_update_elem(&idents, &sk, &ident, BPF_ANY);
+	if (newstate < TCP_FIN_WAIT1 || newstate == TCP_LAST_ACK) {
+		s = bpf_sk_storage_get(&birth, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
+		if (newstate < TCP_FIN_WAIT1) { s->birth = bpf_ktime_get_ns(); s->flags |= HAS_BIRTH; }
+		if (newstate == TCP_SYN_SENT || newstate == TCP_LAST_ACK) {
+			s->pid = pid; bpf_get_current_comm(s->comm, sizeof(s->comm)); s->flags |= HAS_IDENT;
+		}
+		return 0;
 	}
 ...
-	start = bpf_map_lookup_elem(&birth, &sk);
-	identp = bpf_map_lookup_elem(&idents, &sk);
-	rx_b = BPF_CORE_READ(tp, bytes_received);
-	tx_b = BPF_CORE_READ(tp, bytes_acked);
-	bpf_perf_event_output(args, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
-	bpf_map_delete_elem(&birth, &sk);
-	bpf_map_delete_elem(&idents, &sk);
+	s = bpf_sk_storage_get(&birth, sk, 0, 0);
+	struct tcp_sock *tp = bpf_skc_to_tcp_sock(sk);
+	e->rx_b = tp->bytes_received;
+	e->tx_b = tp->bytes_acked;
+	bpf_ringbuf_submit(e, 0);
+	bpf_sk_storage_delete(&birth, sk);
```
注：经典 tracepoint 的 record 里已经有 sport/saddr。tp_btf 下这两个字段属于 inet_sock，在 `struct sock` 之外，只能 probe read。这一点抵消了一部分收益。

## llcstat：1.25×　`L6 C3`

完整 diff 见 C3 的例子。key 里本来就带 cpu，value 不会被多个 CPU 共享，所以不需要原子操作。

## tcpstates：1.25×　`X3 S3 S5 C4`

```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, MAX_ENTRIES);
-	__type(key, struct sock *);
+	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
+	__uint(map_flags, BPF_F_NO_PREALLOC);
+	__type(key, int);
 	__type(value, __u64);
 } timestamps SEC(".maps");
 ...
-SEC("tracepoint/sock/inet_sock_set_state")
-int handle_set_state(struct trace_event_raw_inet_sock_set_state *ctx)
+SEC("tp_btf/inet_sock_set_state")
+int BPF_PROG(handle_set_state, struct sock *sk, int oldstate, int newstate)
 ...
-	tsp = bpf_map_lookup_elem(&timestamps, &sk);
+	tsp = bpf_sk_storage_get(&timestamps, sk, 0,
+				 newstate == TCP_CLOSE ? 0 : BPF_SK_STORAGE_GET_F_CREATE);
 ...
-	if (ctx->newstate == TCP_CLOSE)
-		bpf_map_delete_elem(&timestamps, &sk);
-	else
-		bpf_map_update_elem(&timestamps, &sk, &ts, BPF_ANY);
+	if (newstate == TCP_CLOSE) {
+		if (tsp) bpf_sk_storage_delete(&timestamps, sk);
+	} else if (tsp) {
+		*tsp = ts;                                     /* 原地写，不需要 update */
+	}
```
C4（IPv4 地址只写 4 字节）的 diff 见 C4 的例子 2。

## bitesize：1.22×　`S1 L1 L6`

```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
 ...
-	if (filter_dev) {
-		struct gendisk *disk = get_disk(rq);
-		dev = disk ? MKDEV(BPF_CORE_READ(disk, major), BPF_CORE_READ(disk, first_minor)) : 0;
-		if (targ_dev != dev) return 0;
-	}
+	if (filter_dev && targ_dev != disk_dev_btf(get_disk_btf(rq)))
+		return 0;
 ...
-	histp = bpf_map_lookup_elem(&hists, &hkey);
-	if (!histp) {
-		bpf_map_update_elem(&hists, &hkey, &initial_hist, 0);
-		histp = bpf_map_lookup_elem(&hists, &hkey);
-		if (!histp) return 0;
-	}
-	__sync_fetch_and_add(&histp->slots[slot], 1);
+	histp = bpf_map_lookup_elem(&hists, &hkey);
+	if (histp) { histp->slots[slot]++; return 0; }       /* per-CPU 普通加法 */
+	struct hist init = {};
+	init.slots[slot] = 1;
+	if (!bpf_map_update_elem(&hists, &hkey, &init, BPF_NOEXIST))
+		return 0;
```

## offcputime：1.20×　`S3 L1 L2 L6`

- 每个 blocked 事件要做两次 `bpf_get_stackid`，这是主要开销，没法去掉，所以加速比有限。
- `info` 改成先 lookup，未命中才插入。原版每次 switch 都直接尝试 `update(NOEXIST)`，绝大多数时候会因为已存在而失败，但仍然要拿一次 bucket 锁。

```diff
-	if (allow_record(prev)) {
-		pid = BPF_CORE_READ(prev, pid);
-		...
-		bpf_map_update_elem(&start, &pid, &i_key, 0);
-		bpf_probe_read_kernel_str(&val.comm, sizeof(prev->comm), BPF_CORE_READ(prev, comm));
-		val.delta = 0;
-		bpf_map_update_elem(&info, &i_key.key, &val, BPF_NOEXIST);   /* 每次都尝试，通常失败 */
-	}
-	pid = BPF_CORE_READ(next, pid);
-	i_keyp = bpf_map_lookup_elem(&start, &pid);
-	...
-	bpf_map_delete_elem(&start, &pid);
+	u32 pid = prev->pid, tgid = prev->tgid, flags = prev->flags;
+	if (allow(tgid, pid, flags, state != -1 ? task_state_btf(prev) : 0)) {
+		ik = bpf_task_storage_get(&start, prev, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+		ik->start_ts = bpf_ktime_get_ns();
+		fill_key(ctx, &ik->key, pid, tgid, flags);                    /* 两次 get_stackid */
+		if (!bpf_map_lookup_elem(&info, &ik->key)) {                  /* 先 lookup */
+			struct val_t val = { .delta = 0 };
+			__builtin_memcpy(val.comm, prev->comm, TASK_COMM_LEN);
+			bpf_map_update_elem(&info, &ik->key, &val, BPF_NOEXIST);
+		}
+	}
+	ik = bpf_task_storage_get(&start, next, 0, 0);
+	if (!ik || !ik->start_ts) return 0;
+	account(ik);
+	ik->start_ts = 0;
```

## wakeuptime：1.20×　`S3 L1 L4 L6`

```diff
-struct { __uint(type, BPF_MAP_TYPE_HASH); ... } start SEC(".maps");
+DEFINE_TASK_TS_MAP(start);
 /* sched_switch */
-	u64 pid_tgid = bpf_get_current_pid_tgid();
-	if (targ_pid && targ_pid != pid)
+	if (targ_pid && targ_pid != prev->tgid)          /* load 代替 helper */
 		return 0;
-	bpf_map_update_elem(&start, &tid, &ts, BPF_ANY);
+	tsp = bpf_task_storage_get(&start, prev, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	if (tsp) *tsp = bpf_ktime_get_ns();
 /* sched_wakeup */
-	tsp = bpf_map_lookup_elem(&start, &tid);
-	bpf_map_delete_elem(&start, &tid);
-	delta = bpf_ktime_get_ns() - *tsp;              /* 原版：delete 之后还在读 *tsp */
+	tsp = bpf_task_storage_get(&start, p, 0, 0);
+	if (!tsp || !*tsp) return 0;
+	delta = bpf_ktime_get_ns() - *tsp;
+	*tsp = 0;
 ...
-	bpf_probe_read_kernel(&key.target, sizeof(key.target), p->comm);
+	__builtin_memcpy(key.target, p->comm, TASK_COMM_LEN);
-	count_key = bpf_map_lookup_or_try_init(&counts, &key, &zero);
-	if (count_key) __atomic_add_fetch(count_key, delta, __ATOMIC_RELAXED);
+	cnt = bpf_map_lookup_elem(&counts, &key);
+	if (cnt) { __atomic_add_fetch(cnt, delta, __ATOMIC_RELAXED); return 0; }
+	if (!bpf_map_update_elem(&counts, &key, &delta, BPF_NOEXIST))   /* 直接插最终值 */
+		return 0;
```

## execsnoop：1.20×　`L1 L2 S5`

改动很小。真正的大头是 7.8KB 的 event 模板拷贝：event 必须在 exec 过程中一直存在（exec 会睡眠，也可能迁移 CPU），只能放在 map 里，而往 map 里放值就必须拷贝一次，所以这部分去不掉。

```diff
-	task = (struct task_struct*)bpf_get_current_task();
-	event->ppid = (pid_t)BPF_CORE_READ(task, real_parent, tgid);
+	task = bpf_get_current_task_btf();
+	event->ppid = (pid_t)task->real_parent->tgid;
 ...
 struct {
-	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
+	__uint(type, BPF_MAP_TYPE_RINGBUF);
+	__uint(max_entries, 16 * 1024 * 1024);
 } events SEC(".maps");
 ...
-		bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, event, len);
+		bpf_ringbuf_output(&events, event, len, 0);
```
exit 处的 uid 过滤**保留**，因为 setuid exec 会改变 uid。

## tcpconnlat：1.16×　`L1 S3 S5`

```diff
-struct { __uint(type, BPF_MAP_TYPE_HASH); __type(key, struct sock *); ... } start SEC(".maps");
+struct {
+	__uint(type, BPF_MAP_TYPE_SK_STORAGE);
+	__uint(map_flags, BPF_F_NO_PREALLOC);
+	__type(key, int);
+	__type(value, struct piddata);
+} start SEC(".maps");
 ...
 SEC("fentry/tcp_rcv_state_process")
 int BPF_PROG(fentry_tcp_rcv_state_process, struct sock *sk)
 {
-	return handle_tcp_rcv_state_process(ctx, sk);
-	/* 内部第一句：BPF_CORE_READ(sk, __sk_common.skc_state) != TCP_SYN_SENT —— 每个 TCP 包都要做一次 probe read */
+	if (sk->__sk_common.skc_state != TCP_SYN_SENT)       /* 一条 load，绝大多数调用到这里就返回 */
+		return 0;
+	p = bpf_sk_storage_get(&start, sk, 0, 0);
+	if (!p || !p->ts) return 0;
+	...
+	p->ts = 0;                                            /* 不用 delete，storage 随 sock 销毁 */
```
kprobe 回退路径保留了 HASH（`start_raw`），`tcp_destroy_sock` 仍然会清理它。

## cpufreq：1.13×　`S1 L4 L6`

```diff
-struct hist syswide = {};
+struct hist_row { __u32 slots[32]; };
+struct hist_row syswide[NR_SHARDS] __attribute__((aligned(64))) = {};
 ...
-	u32 freq_mhz, pid = bpf_get_current_pid_tgid();
-	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
-		return 0;
 	freq_mhz = freqs_mhz[cpu];
 	if (!freq_mhz)
 		return 0;                                         /* 先做这个 .bss load */
+	if (filter_cg && !bpf_current_task_under_cgroup(&cgroup_map, 0))
+		return 0;
 ...
-	__sync_fetch_and_add(&syswide.slots[slot], 1);
+	SHARD_ADD(s, syswide[s].slots[slot], 1);
```

## biostacks：1.13×　`S2 S1 L1`

- 栈数组改为 stackid，key 从 192B 降到 28B（S2）。这部分 diff 见 S2 的例子 2。
- 改用 PERCPU_HASH，`__sync_fetch_and_add` 换成 `++`（S1）。
- fentry/tp_btf 上 disk 的 major/minor 直接 load（L1）。
- 和 `../biostacks_aggressive.bpf.c` 完全相同。
- 收益有限的原因：`bpf_get_stackid` 做栈回溯的开销占了主导。

## futexctn：1.04×　`S3 T0 C3 L6`

T0 的 diff 见 T0 的例子。S3 部分：
```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, MAX_ENTRIES);
-	__type(key, u64);
+	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
+	__uint(map_flags, BPF_F_NO_PREALLOC);
+	__type(key, int);
 	__type(value, struct val_t);
 } start SEC(".maps");
 ...
-	bpf_get_current_comm(&histp->comm, sizeof(histp->comm));   /* C3：原版每次争用都写 comm */
```
收益小的原因：这个 workload 下 futex 争用事件本身很少。原版里真正热的路径只是 enter 处的过滤，两个版本在这部分开销一样。

## tcpsynbl：1.03×　`S1 L6 L1`

```diff
-	__uint(type, BPF_MAP_TYPE_HASH);
+	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
 ...
 SEC("fentry/tcp_v4_syn_recv_sock")
-	return do_entry(sk);   /* BPF_CORE_READ(sk, sk_max_ack_backlog) / sk_ack_backlog */
+	return account(sk->sk_max_ack_backlog, sk->sk_ack_backlog);
 ...
-	histp = bpf_map_lookup_or_try_init(&hists, &max_backlog, &zero);
-	__sync_fetch_and_add(&histp->slots[slot], 1);
+	histp = bpf_map_lookup_elem(&hists, &max_backlog);
+	if (histp) { histp->slots[slot]++; return 0; }
+	... NOEXIST 插入 init ...
```
收益小的原因：每个事件都是冷缓存的 SYN 处理，每秒只有几千次，固定开销占了主导。

## biolatency：1.02×　`L1 L4 C1 S1`

```diff
 static __always_inline int trace_rq_start(struct request *rq, int issue, const bool btf)
 {
-	if (issue && targ_queued && BPF_CORE_READ(rq, q, elevator))
+	if (issue && targ_queued &&
+	    (btf ? (void *)rq->q->elevator : (void *)BPF_CORE_READ(rq, q, elevator)))
 		return 0;
-	ts = bpf_ktime_get_ns();                  /* L4：挪到 dev 过滤之后 */
 	if (filter_dev) { ... disk_dev_btf(get_disk_btf(rq)) ... }
+	ts = bpf_ktime_get_ns();
 	bpf_map_update_elem(&start, &rq, &ts, 0);
 ...
 /* complete */
+	if (!targ_per_disk && !targ_per_flag) {
+		u64 cpu = shard_id();
+		SHARD_ADD(cpu, hist_all[cpu][slot], 1);
+		goto cleanup;
+	}
```
- 收益几乎为 0 的原因：瓶颈在以 `struct request *` 为 key 的 `start` hash，每个请求都要 update、lookup、delete 一遍。
- `request` 上没有可以挂 local storage 的地方，所以 S3 用不上。

## profile：1.01×　`L6 L5`

```diff
-	static const u64 zero;
-	struct key_t key = {};
+	static const u64 one = 1;
+	struct key_t key;                              /* L5：28B，没有 padding，所有字段都会写 */
 ...
-	valp = bpf_map_lookup_or_try_init(&counts, &key, &zero);
-	if (valp)
-		__sync_fetch_and_add(valp, 1);
+	valp = bpf_map_lookup_elem(&counts, &key);
+	if (valp) { __sync_fetch_and_add(valp, 1); return 0; }
+	if (!bpf_map_update_elem(&counts, &key, &one, BPF_NOEXIST))   /* 直接插 1 */
+		return 0;
```
收益几乎为 0 的原因：两次 `bpf_get_stackid` 占了约 1.5µs，剩下的部分只有几十 ns。

## mountsnoop：1.01×　`S3 L1`

```diff
-	struct arg arg = {};
-	arg.ts = bpf_ktime_get_ns();
-	arg.op = op;
-	switch (op) { case MOUNT: ... __builtin_memcpy(&arg.sys, sys_arg, sizeof(*sys_arg)); break; default: goto skip; }
-	bpf_map_update_elem(&args, &tid, &arg, BPF_ANY);
+	if (op < MOUNT || op > MOVE_MOUNT)
+		return 0;
+	arg = bpf_task_storage_get(&args, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	arg->ts = bpf_ktime_get_ns();
+	arg->op = op;
+	__builtin_memcpy(&arg->sys, sys_arg, sizeof(*sys_arg));
 ...
-	eventp->mnt_ns = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);   /* 3 跳 */
+	eventp->mnt_ns = task->nsproxy->mnt_ns->ns.inum;
 ...
-	bpf_map_delete_elem(&args, &tid);
+	argp->op = OP_MIN;	/* consumed */
```
收益几乎为 0 的原因：每次 mount 系统调用本身要几 µs，加上路径字符串的 probe read，BPF 里能省的部分占比很小。

## klockstat：0.98×（持平）　`S3 T0 L6`

```diff
 struct {
-	__uint(type, BPF_MAP_TYPE_HASH);
-	__uint(max_entries, MAX_ENTRIES);
-	__type(key, u32);
+	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
+	__uint(map_flags, BPF_F_NO_PREALLOC);
+	__type(key, int);
 	__type(value, struct task_state);
 } task_states SEC(".maps");
 ...
-	tid = (u32)task_id;
-	state = bpf_map_lookup_elem(&task_states, &tid);
+	state = bpf_task_storage_get(&task_states, bpf_get_current_task_btf(), 0, 0);
 ...
+	if (per_thread) {
+		ls->hld_count++;
+		ls->hld_total_time += delta;
+	} else {
 		__sync_fetch_and_add(&ls->hld_count, 1);
 		__sync_fetch_and_add(&ls->hld_total_time, delta);
+	}
```
没有变快的原因：每次锁争用都要做一次 `bpf_get_stackid`，开销完全由它决定。0.98× 在噪声范围内，每轮的范围是 0.89–1.01。

---

## 没有测量的程序（只做了加载检查）

### softirqs　`S1`，另外修掉了原版过不了 verifier 的问题
```diff
-struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1); ... } start SEC(".maps");
-__u64 counts[NR_SOFTIRQS] = {};
-__u64 time[NR_SOFTIRQS] = {};
-struct hist hists[NR_SOFTIRQS] = {};
+struct cpu_stats {
+	__u64 start;
+	__u64 counts[NR_SOFTIRQS_ROUND];
+	__u64 time[NR_SOFTIRQS_ROUND];
+	struct hist hists[NR_SOFTIRQS_ROUND];
+} __attribute__((aligned(64)));
+struct cpu_stats stats[NR_SHARDS] = {};
 ...
 	if (vec_nr >= NR_SOFTIRQS)
 		return 0;
+	asm volatile("%0 &= 0xf" : "+r"(v));   /* 原版被 5.15 verifier 以 "unbounded memory access" 拒绝 */
-	__sync_fetch_and_add(&counts[vec_nr], 1);
-	__sync_fetch_and_add(&time[vec_nr], delta);
+	SHARD_ADD(c, s->counts[v], 1);
+	SHARD_ADD(c, s->time[v], delta);
```

### runqlen　`S1 L1`
```diff
-	task = (void*)bpf_get_current_task();
-	if (targ_host)
-		slot = BPF_CORE_READ(task, se.cfs_rq, rq, nr_running);
-	else
-		slot = cfs_rq_get_nr_running_or_nr_queued(BPF_CORE_READ(task, se.cfs_rq));
+	struct task_struct *task = bpf_get_current_task_btf();
+	struct cfs_rq *cfs = task->se.cfs_rq;
+	slot = targ_host ? cfs->rq->nr_running : cfs_len(cfs);
 ...
-	hist = &hists[cpu];   /* 非 per-cpu 模式下 cpu = 0：所有 CPU 抢 hists[0] */
-	__sync_fetch_and_add(&hist->slots[slot], 1);
+	cpu = shard_id();
+	SHARD_ADD(cpu, hists_all[cpu].slots[slot], 1);
```
原版依赖本仓库 `core_fixes.bpf.h` 里缺少的 helper，所以加载不了。优化版自带了一个 `cfs_len()`，CO-RE 逻辑相同。

### bindsnoop　`X1 L4 L1 S5`
```diff
-SEC("kprobe/inet_bind")  ... probe_entry: bpf_map_update_elem(&sockets, &tid, &socket, BPF_ANY);
-SEC("kretprobe/inet_bind") ... probe_exit: socketp = bpf_map_lookup_elem(&sockets, &tid); ... delete
+SEC("fexit/inet_bind")
+int BPF_PROG(ipv4_bind_exit, struct socket *socket, struct sockaddr *uaddr, int addr_len, int ret)
+{
+	return bind_done(socket, ret, 4);
+}
 ...
-	port = bpf_map_lookup_elem(&ports, &sport);        /* 每次都查 */
-	if (filter_by_port && !port)
+	if (filter_by_port && !bpf_map_lookup_elem(&ports, &sport))   /* L4：只在需要时查 */
 ...
-	sock = BPF_CORE_READ(socket, sk);
-	event.bound_dev_if = BPF_CORE_READ(sock, __sk_common.skc_bound_dev_if);
+	sk = socket->sk;
+	e->bound_dev_if = sk->__sk_common.skc_bound_dev_if;
```
inet_sock 的选项 getter 在本仓库的 `core_fixes.bpf.h` 里缺失，原版因此加载不了。优化版自带了这些 getter，`<= 6.5` 和 `>= 6.6` 两种布局都支持。

### sigsnoop　`L1 S3 S5`
```diff
 SEC("tracepoint/signal/signal_generate")
-	get_tcomm(tpid, event.tcomm, sizeof(event.tcomm));    /* bpf_task_from_pid kfunc + 引用计数 + probe read */
+	__builtin_memcpy(e->tcomm, ctx->comm, sizeof(e->tcomm)); /* tracepoint record 里已经有被信号进程的 comm */
```
原版和优化版都用到了 weak kfunc（`bpf_task_from_pid`），libbpf 0.5 不支持，两个都加载不了。

### drsnoop　`S3 S5`
```diff
-	bpf_map_update_elem(&start, &pid, &piddata, 0);
+	p = bpf_task_storage_get(&start, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
+	p->ts = bpf_ktime_get_ns();
 ...
-	piddatap = bpf_map_lookup_elem(&start, &pid);
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
-	bpf_map_delete_elem(&start, &pid);
+	p = bpf_task_storage_get(&start, bpf_get_current_task_btf(), 0, 0);
+	if (!p || !p->ts) return 0;
+	p->ts = 0;
+	e = bpf_ringbuf_reserve(...); ... bpf_ringbuf_submit(e, 0);
```

### numamove　`S3 S1`
```diff
-struct { __uint(type, BPF_MAP_TYPE_HASH); ... } start SEC(".maps");
-__u64 latency = 0;
-__u64 num = 0;
+DEFINE_TASK_TS_MAP(start);
+struct mstat { __u64 latency; __u64 num; __u64 pad[6]; };
+struct mstat stats[NR_SHARDS] __attribute__((aligned(64))) = {};
 ...
-	__sync_fetch_and_add(&latency, delta / 1000000U);
-	__sync_fetch_and_add(&num, 1);
+	SHARD_ADD(c, stats[c].latency, delta / 1000000U);
+	SHARD_ADD(c, stats[c].num, 1);
```

### oomkill　`X3 L1 L2`
```diff
-SEC("kprobe/oom_kill_process")
-int BPF_KPROBE(oom_kill_process, struct oom_control *oc, const char *message)
+SEC("fentry/oom_kill_process")
+int BPF_PROG(oom_kill_process, struct oom_control *oc, const char *message)
 {
+	struct task_struct *chosen = oc->chosen;                       /* L2：只读一次 */
-	data->tpid = BPF_CORE_READ(oc, chosen, tgid);
-	data->pages = BPF_CORE_READ(oc, totalpages);
-	bpf_probe_read_kernel(&data->tcomm, sizeof(data->tcomm), BPF_CORE_READ(oc, chosen, comm));
+	data->tpid = chosen->tgid;
+	data->pages = oc->totalpages;
+	__builtin_memcpy(&data->tcomm, chosen->comm, sizeof(data->tcomm));
```

### mdflush　`S5`
```diff
-	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
+	__uint(type, BPF_MAP_TYPE_RINGBUF);
+	__uint(max_entries, 256 * 1024);
 ...
-	struct event event = {};
-	...
-	bpf_perf_event_output(ctx, &events, BPF_F_CURRENT_CPU, &event, sizeof(event));
+	emit(get_gendisk(bio));   /* reserve → memset → 填字段 → submit */
```

---

## 附：哪类优化贡献最大（经验总结）

| 程序里如果有… | 首选的优化 | 典型收益 |
|---|---|---|
| tid/pid → 时间戳的 HASH（entry/exit 配对） | S3 TASK_STORAGE | 1.5–3× |
| kprobe+kretprobe 中间传参的 HASH | X1 fexit | 1.7–3.5× |
| 全局 `__sync_fetch_and_add` 计数或直方图 | S1 分片 | 1.7–2× |
| 默认模式下根本用不到的写 | C1 rodata 特化 | 最高 3.5×（syscount） |
| 大量 `BPF_CORE_READ`，并且能拿到 BTF 指针 | X3+L1 | 1.2–2.4× |
| `bpf_perf_event_output` 加上大的栈事件 | S5 ringbuf 原地写 | 1.2–3× |
| 热路径上有 `bpf_get_stackid` | 基本没救 | ~1.0× |
