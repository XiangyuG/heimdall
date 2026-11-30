# libbpf-tools 优化目录 + 假设 DSL 设计草案

范围：本目录下 57 个原始 `*.bpf.c`（不含 `*_op` / `*_aggressive`）。逐个读过源码，并对照了
现有 checker（`verify_equivalence.py` + `angr_ebpf/simos_ebpf.py`）和 `witness_dsl` v0.1。

文档结构：

1. 现有 checker 的模型，以及它对优化意味着什么
2. 优化技术目录（按"需要什么证明前提"分层）
3. 逐程序清单（57 个）
4. 假设分类 → DSL v0.2 扩展草案（语法 + 每条语句的证明义务 + 例子）
5. 读代码时发现的问题
6. 建议的推进顺序

---

## 1. 现有 checker 的模型（决定了哪些优化"天然能过"）

| 建模对象 | 现在的做法 | 对优化的影响 |
|---|---|---|
| `pid_tgid` / `uid_gid` / `smp_processor_id` / `current_task(_btf)` | 每个都是**单一**共享符号（`input_pid_tgid` 等） | 合并/重复调用（CSE）天然等价 ✅ |
| `ktime_get_ns` | 按调用序号 `input_ktime_v{N}`，单调约束 | 增删/合并 ktime 调用会让序号错位 → 误报 |
| 内核内存读（`bpf_probe_read*`, `BPF_CORE_READ`） | 非 BPF 内存一律变成 `input_probe_read_kernel_v{N}`，**按调用序号、与地址无关** | (a) 删掉/合并/批量化读 → 序号错位 → **误报**；(b) BTF 直接 load 产生 `mem_*` 符号，无法与原程序匹配 → **误报**；(c) **不可靠**：优化版把同序号、同大小的读换成另一个字段（如 `tgid`↔`pid`），会被判等价 |
| `percpu_hash` / `lru_hash` / `lru_percpu_hash` | 公式里当作 `hash`；但 `_check_map_type_consistency`（`verify_equivalence.py:1305`，在 `run_verification_rust_only` 开头调用）会比较两边 map 类型分布，**不一致就直接拒绝** | 粗粒度守卫：错的（biopattern_op）被拒，对的（vfsstat per-CPU、filetop LRU）也被拒。S1/S4 目前一律过不了 |
| `percpu_array` | 同上，当作 `array` | 同上 |
| `perf_event_array` / `ringbuf` | 都当作 array/输出槽；类型检查同样拒绝 perf↔ringbuf | S5 目前一律过不了 |
| helper 失败 | `--helper-fail-mode off/all/selected`，失败位 `input_helper_fail_*` | 合并读的"失败粒度"不同，需要可声明的 `nofail` |
| 观察面 | 返回值 + 所有 map + 所有 `.data` 全比（DSL 设计决定 (4)） | "私有 map 不比较""字符串 NUL 之后无所谓"等放宽目前**无法表达** |

结论：最常见、收益也最直接的几类优化（BTF 直接 load、CSE、批量读）**语义上不需要任何假设**，
但现在的 checker 会因为"按序号建模内核内存"而误报。per-CPU / LRU / ringbuf 这几类则被 map 类型一致性检查一刀切拒绝，不管对错。
所以第 4 节的 DSL 扩展需要配一处 checker 改动：**内核内存按 (基址表达式, 偏移, 大小) 建模**（见 §4.4）。

---

## 2. 优化技术目录

层级（Tier）= 让 semantic checker 接受这个优化最少需要什么：

- **T0** 无需假设（纯局部重写；部分依赖 §4.4 的内存模型修正）
- **T1** 现有 DSL 已能表达（`range` / `ignore flag of`）
- **T2** 需要新的**环境假设**
- **T3** 需要新的**状态对应关系**（binding：map 布局/存储位置变了）
- **T4** 需要放宽**观察契约**（用户态到底看什么）
- **T5** 跨多次调用的结构变换（单次调用等价检查覆盖不了）

### L 组：局部重写

| ID | 技术 | 典型程序 | Tier | 假设 / 备注 |
|---|---|---|---|---|
| **L1** | 在 BTF 类型上下文里用直接 load 代替 `BPF_CORE_READ`/`bpf_probe_read_kernel`：`tp_btf`/`fentry`/`fexit` 参数、`tracepoint` ctx 字段、`bpf_get_current_task_btf()`、map value 本身、kprobe 里 `PT_REGS_PARMx_CORE`→`PT_REGS_PARMx` | biopattern, biosnoop, bitesize, cpudist, runqlat, runqslower, offcputime, wakeuptime, hardiqs, tcpktlat, tcpconnlat(fentry), memleak(tp), exitsnoop, mountsnoop, filelife, ksnoop | T0* | 语义上等价：BTF load 出错时 verifier 插入的异常处理会把目标置 0，和 probe read 失败清零一致。*现有 checker 会误报，需要 §4.4。`raw_tp` 变体必须保留 probe read |
| **L2** | 公共子表达式消除：同一次调用里重复读同一个内核字段或调用同一个纯 helper | offcputime（prev 的 pid/tgid/flags 各读 2 次）、oomkill（`oc->chosen` 2 次）、runqslower（`prev->pid` 2 次）、opensnoop（`pid_tgid` 2 次） | T0 / T2 | 纯 helper 本来就是 T0。重复读内核字段需要 **`stable`**（同一次调用内内存不变） |
| **L3** | 批量读：相邻字段一次 probe read | filetop（inode 头一次读）、execsnoop（argv 指针数组一次读）、tcp*（saddr/daddr/ports） | T2 | `stable` + **`nofail`**（原程序逐字段失败、逐字段清零，批量读则全有或全无）+ CO-RE 布局连续（部署假设） |
| **L4** | 便宜的纯过滤条件前移，昂贵的计算下沉到早退之后 | cpudist（4 次 CORE 读 + ktime 在 filter_cg 之前）、slabratetop（读 `cachep->name` 在 target_pid 过滤之前）、exitsnoop（cgroup helper 在 rodata 判断之前）、bindsnoop（`!filter_by_port` 时仍然查 ports 表）、syscount exit | T0 | 被移动的 helper 必须无副作用（`current_task_under_cgroup`、`get_current_*`、probe read 都满足）。移动 ktime 会改变序号，需要对齐 |
| **L5** | 去掉或下沉 `= {}` 清零 | statsnoop（每次 304B）、runqslower（每次 sched_switch 清 48B+16B，绝大多数路径用不上）、biostacks（200B）、ksnoop `clear_trace`（144B）、execsnoop（每次 exec 拷 7.8KB 全零） | T0 / T4 | 注意：结构体 padding 会随 perf/ringbuf 输出，属于可观察字节，必须保留清零或显式补零。execsnoop 那一项要求 map 私有（D1） |
| **L6** | 精简 map 操作 | **tcptop**：原地 `+=` 后又 `update(EXIST)` 把值拷回自身——直接删掉；biolatency/bitesize/cpudist/filetop/slabratetop/klockstat：lookup→update(ANY)→lookup 改成 `lookup_or_try_init` 或一次带最终值的 `NOEXIST` 插入；capable：lookup+update 改成 update(NOEXIST) 看返回值；tcplife：已存在的 key 原地改 | T0 | 单线程模型下等价。并发下有细微差别（race 时谁先插入），属于原程序本来就有的竞争 |
| **L7** | `__always_inline`、对 rodata 做常量折叠、`#pragma unroll` | fsdist（`probe_return` 不 inline，`op>=F_MAX_OP` 的检查成了运行时判断）、filetop、softirqs/hardiqs 的 `is_target_cpu`、tcprtt/runqslower/bitesize 的 rodata 循环 | T0 | 纯代码生成层面。frozen `.rodata` 的分支 verifier 本来就会剪掉，循环则不会 |
| **L8** | 字符串用 `_str` 版本读，并按实际最大长度开 buffer | filetop（4KB 定长 `probe_read` 读 `d_name`）、slabratetop（32B 定长读）、oomkill/tcplife（comm） | T4 | 读出来的字节在 NUL 之后不同，需要 **`cstring`** 契约 |

### S 组：状态 / 存储布局变换

| ID | 技术 | 典型程序 | Tier | 假设 / 备注 |
|---|---|---|---|---|
| **S1** | **per-CPU 分片**：全局 `__sync_fetch_and_add` 换成 `PERCPU_ARRAY`/`PERCPU_HASH`，用户态做归并 | 全局变量：cachestat、vfsstat、softirqs、funclatency、fsdist、numamove、readahead、cpufreq(syswide)、runqlen；hash 值：biolatency、bitesize、biostacks、cpudist、runqlat、profile、syscount、futexctn、klockstat、tcprtt、tcpsynbl、tcpconnect(count)、wakeuptime、offcputime、hardiqs、slabratetop、llcstat、tcptop、biotop、filetop | T3 | 要求字段的更新是**可归并聚合**：`+`（计数/直方图/求和）、`min`、`max`、`argmax`（klockstat 的 max_time+id+comm 一组）、`any`（comm）。**读了旧值再决定怎么写的状态不可分片**，例如 biopattern 的 `last_sector`（见 §5） |
| **S2** | key 重编码 | biostacks（160B 栈数组 → stackid）、biolatency/cpudist/runqlat 默认配置下 key 恒为常量 → ARRAY[0]、hardiqs（name → irq/action 指针）、现有例子 `reduce_queue_key_width` | T3 | key 映射 f 在可达 key 上必须单射。stackid 依赖 STACK_TRACE map 不冲突、不溢出（`BPF_F_FAST_STACK_CMP` 本身就是近似比较） |
| **S3** | 以 tid 为 key 的 HASH → `TASK_STORAGE` | runqlat、runqslower、offcputime、wakeuptime、cpudist（sched_switch 里 prev/next 的 task 指针都有）、syscount、funclatency、fsdist、fsslower、numamove、drsnoop、readahead(in_readahead)、biotop | T3 | binding：`orig.start[tid] ↔ opt.tstore[task(tid)]`。部署前提：内核 ≥ 5.11。task 退出时自动清理，原 HASH 会留下残余项，所以私有 map 的残余项差异需要 D1 |
| **S4** | HASH → LRU_HASH | filetop、biotop、profile、tcptop 等 key 空间无界的统计表 | T2 | 只有表满时行为才不同：**`not_full`**。（现在会被 map 类型一致性检查拒绝） |
| **S5** | perf buffer → ringbuf（直接在 reserve 出来的空间里填事件，省一次栈拷贝） | 22 个用 `bpf_perf_event_output` 的程序：execsnoop、opensnoop、biosnoop、tcpconnect、tcplife、sigsnoop、statsnoop、fsslower、bindsnoop、capable、drsnoop、exitsnoop、mdflush、runqslower、solisten、syncsnoop、tcpconnlat、tcpstates、tcptracer、gethostlatency、javagc、bashreadline | T3/T4 | 事件流等价（record 序列 + 每条字节内容）。perf 是 per-CPU 有序，ringbuf 是全局有序，跨 CPU 的交错顺序不同 → 需要契约 **`stream ... unordered_across_cpu`** |

### C 组：依赖配置或观察契约的放宽

| ID | 技术 | 典型程序 | Tier | 假设 / 备注 |
|---|---|---|---|---|
| **C1** | 配置特化（rodata 固定）→ 删死代码、换 map 类型 | **syscount**：`measure_latency=false` 时 `start` 只写不读，sys_enter 每次系统调用都白做一次 hash update；biolatency 默认配置下 hist key 恒为 0；cpudist/runqlat 默认 `hkey=-1`；memleak `combined_only`/`trace_all` | T1 | 现有 `range` 语句作用于 rodata 全局变量即可：`original.measure_latency in [0,0];`（需要 `lower.py` 支持 rodata 名）。配合 D1 才能删掉对私有 map 的写 |
| **C2** | 删除私有状态上的死写 | syscount（同上）、klockstat kprobe 变体（在 `targ_lock`/`tracing_task` 过滤之前就写 `locks`）、execsnoop（只初始化 header，args 尾部不清） | T4 | 契约 **`private M`**：用户态不读 M。checker 需要额外证明，在当前假设下所有程序都不会以影响输出的方式读 M |
| **C3** | 新鲜度放宽：comm 每次都写 → 只在初始化时写；目标进程 comm 延后到 exit 再取 | futexctn、llcstat、syscount(`save_proc_name`)、sigsnoop(`bpf_task_from_pid` kfunc) | T4 | 契约 **`stale M[:].comm`**：值取自该 key 历史上出现过的某个合法值即可。这会改变可观察行为（进程改名时），需要用户确认可以接受 |
| **C4** | 不关心的字节 | statsnoop/bashreadline/filetop 字符串尾部、union 中未使用的分支 | T4 | **`cstring`** / **`dontcare`**。padding 不能列入（会泄露内核栈数据） |
| **C5** | 合并时间戳：一次调用里两次 ktime 合成一次 | tcplife、biosnoop 一类（entry/exit 内部多次取时间） | T2 | **`skew ktime <= ε`**。按测量精度给出界 |
| **C6** | 删掉 exit 处重复的过滤条件 | funclatency/hardiqs/bindsnoop（exit 再查 cgroup）、fsslower（exit 再查 target_pid） | T2 | **`invariant cgroup/tid→pid across entry,exit`**。⚠️ execsnoop 的 uid **不能**这样删：setuid 程序在 exec 期间 uid 会变 |

### X 组：跨调用的结构变换

| ID | 技术 | 典型程序 | Tier | 假设 / 备注 |
|---|---|---|---|---|
| **X1** | kprobe+kretprobe（用私有 map 传参）合并成单个 fexit（参数和返回值同时可见） | bindsnoop、capable、filelife(vfs_unlink)、tcpconnect、tcptracer、solisten（已有 fexit 版）、klockstat（已有 fentry 版）、fsdist/funclatency/numamove（成对的 fentry/fexit） | T5 | binding：`orig.sockets[tid] = opt.arg.sk`。需要把两次调用拼成一个 product program 来检查。⚠️ fsslower 不行：exit 时 `ki_pos` 已经被 read 改过了 |
| **X2** | 同一次调用里的 enter/exit 融合 | **memleak** 内核 tracepoint：`gen_alloc_enter` 写 `sizes[tid]`，紧接着 `gen_alloc_exit2` 又 lookup+delete——共 3 次 hash 操作，可以直接传 size | T2+T4 | 区别只在 `sizes[tid]` 原本就有项的时候（用户态 malloc 的 uretprobe 还没回来）：原程序会把它删掉。需要 **`absent original.sizes[tid]`**（内核与用户态追踪互斥），或者 `private sizes` |
| **X3** | 挂载点选择：优先 fentry/tp_btf，不用 kprobe/raw_tp | 27 个双版本程序 | 部署 | 不是语义问题：两版程序体不同（L1），benchmark 时要确认测的是哪一版 |

---

## 3. 逐程序清单

热度：🔥🔥🔥 每次调度/系统调用/包/页访问都触发；🔥🔥 IO/文件操作频率；🔥 低频。

| 程序 | 热点 hook | 热度 | 可用技术 | 关键点 |
|---|---|---|---|---|
| bashreadline | uretprobe readline | 🔥 | S5, C4, L4 | comm 比较 5 个字节可以改成 1 次比较；`data` 没有清零，80B 的 str 尾部是未初始化栈数据（原程序本身就有问题） |
| bindsnoop | kprobe/kretprobe inet_bind | 🔥 | X1, L4, L3, L5, S5, C6 | `!filter_by_port` 时仍然查 ports 表；5 个 bitfield probed read |
| biolatency | tp_btf block_rq_* | 🔥🔥 | S1, C1+S2, L6, L1(btf), S3✗ | key 是 request 指针，不能用 task_storage；默认配置下 hist key 恒为 0 → PERCPU_ARRAY |
| biopattern | tp block_rq_complete | 🔥🔥 | L1 | ⚠️ `last_sector` 依赖跨事件的先后顺序，**S1 不可用**（见 §5） |
| biosnoop | tp_btf block_* | 🔥🔥 | L1, L5, S5 | `sizeof(&comm)`=8 bug |
| biostacks | fentry/tp_btf blk_account_io_* | 🔥🔥 | S2(stackid), S1, L5 | 已有 `_op`/`_aggressive` |
| biotop | kprobe blk_mq_start_request 等 | 🔥🔥 | S1, L6, X3, L1 | `+=` 非原子，本来就有 race，per-CPU 化反而更准确；被过滤掉的请求在 start map 里留下残余项 |
| bitesize | tp_btf block_rq_issue | 🔥🔥 | S1, L6, L7 | 已有 `_op` |
| cachestat | fentry 页缓存函数 | 🔥🔥🔥 | S1 | 已有 `_op` |
| capable | kprobe/kretprobe cap_capable | 🔥🔥 | X1, L6(seen), L5, S5 | delete 之后才读 `ap`（RCU 保证安全，但写法很脆弱） |
| cpudist | tp_btf sched_switch | 🔥🔥🔥 | L4, L1, L2, C1+S2, S1, S3, L6 | filter 之前就做了 4 次读 + ktime |
| cpufreq | perf_event 采样 | 🔥🔥🔥 | S1 | `syswide` 全局原子；`freqs_mhz[cpu]` 本来就是按 CPU 分开的 |
| drsnoop | tp_btf vmscan | 🔥 | S3, S5, L5 | — |
| execsnoop | tp sys_enter/exit_execve | 🔥 | L3(argv), C2/L5(7.8KB), S5 | uid 过滤**不可**删（setuid） |
| exitsnoop | tp sched_process_exit | 🔥 | L4, L1(task_btf), S5 | — |
| filelife | kprobe vfs_* | 🔥 | X1(unlink), L1, L5 | ringbuf 已用 |
| filetop | kprobe vfs_read/write | 🔥🔥🔥 | L1, L3, L6, L8, S4, S1 | 已有 `_op`/`_aggressive` |
| fsdist | k(ret)probe / fentry/fexit | 🔥🔥🔥 | S1, S3, L7 | `probe_return` 应该 inline |
| fsslower | k(ret)probe / fentry/fexit | 🔥🔥 | C6, L5, S5, S3 | X1 不可用（`ki_pos` 会变） |
| funclatency | 任意函数 | 🔥🔥🔥 | S1, S3, C6 | — |
| futexctn | tp sys_enter/exit_futex | 🔥🔥🔥 | S1(+,min,max), C3, L5 | 每次 exit：3 次原子 add + 2 次原子读 + 2 次 CAS |
| gethostlatency | uprobe | 🔥 | S5 | perf 直接从 map value 输出（这点已经很好） |
| hardiqs | tp_btf irq_handler_* | 🔥🔥🔥 | S1, S2(name→irq), L7, C6 | 每次中断都 `probe_read_kernel_str(action->name)` |
| javagc | usdt | 🔥 | S5 | — |
| klockstat | fentry/kprobe mutex/rwsem | 🔥🔥🔥 | S1(+, argmax), L6, C2, X1/X3 | kprobe 版先写 `locks` 再过滤；`account()` 4 次原子 + 一组非原子的 max/argmax |
| ksnoop | kprobe 任意函数 | 🔥🔥 | L1（map value 和 pt_regs 都不需要 probe read）, L5 | — |
| llcstat | perf_event | 🔥🔥🔥 | C3(comm), S1 | key 本身含 cpu，已经没有竞争 |
| mdflush | fentry md_flush_request | 🔥 | L1, S5 | — |
| memleak | uprobe malloc 族 + tp kmem | 🔥🔥🔥 | **X2**, L1(tp), S1, C1 | `combined_allocs` 的 max_entries=1（要看用户态是否会 resize） |
| mountsnoop | tp mount 系列 | 🔥 | L1(task_btf), L7 | ringbuf 已用 |
| numamove | fentry/fexit migrate | 🔥🔥 | S1, S3 | — |
| offcputime | tp_btf sched_switch | 🔥🔥🔥 | L2, L1, S3, S1, L6 | prev 的字段被读两遍；每次切换都 comm str read + `update(NOEXIST)` |
| oomkill | kprobe oom_kill_process | 🔥 | L2 | — |
| opensnoop | tp sys_enter/exit_open* | 🔥🔥🔥 | L2, L5 | ringbuf 事件的 `fname.failed` 在 `!full_path` 时没有初始化（原程序本身就有问题） |
| profile | perf_event | 🔥🔥🔥 | S1 | 两次 get_stackid 是主要开销，省不掉 |
| readahead | fentry mark_page_accessed 等 | 🔥🔥🔥 | S1, S3 | 每次页访问都要查一次 birth map，省不掉 |
| runqlat | tp_btf sched_* | 🔥🔥🔥 | L1, C1+S2, S1, S3 | — |
| runqlen | perf_event | 🔥🔥🔥 | S1 | 非 per_cpu 模式下所有 CPU 在 `hists[0]` 上抢原子 |
| runqslower | tp_btf sched_* | 🔥🔥🔥 | L5, L2, L1, S3, S5 | — |
| sigsnoop | tp kill 系列 | 🔥 | C3(tcomm 延后), S5 | kfunc 做 pid 查找 + 引用计数 |
| slabratetop | kprobe kmem_cache_alloc | 🔥🔥🔥 | L4, L6, L8, S1 | — |
| softirqs | tp_btf softirq_* | 🔥🔥🔥 | S1, L7 | 3 个全局数组都用原子操作 |
| solisten | k(ret)probe / fexit | 🔥 | X1/X3, L3 | — |
| statsnoop | tp stat 系列 | 🔥🔥🔥 | L5+C4, S5 | 每次清零 304B |
| syncsnoop | tp sync 系列 | 🔥 | S5 | — |
| **syscount** | tp raw_syscalls | 🔥🔥🔥 | **C1+C2**, L4, S1, C3, S3 | 每个系统调用都无条件写 `start`，即使根本不测延迟；而且从不删除 |
| tcpconnect | k(ret)probe tcp_v*_connect | 🔥 | X1, S1 | — |
| tcpconnlat | kprobe/fentry tcp_rcv_state_process | 🔥🔥 | L1(fentry), L5, S5 | 先判断 state 再做其它事（这点已经很好） |
| tcpktlat | tp_btf tcp_probe | 🔥🔥🔥 | L1 | ringbuf 已用 |
| tcplife | tp inet_sock_set_state | 🔥🔥 | — | 已有 `_op` |
| tcprtt | fentry tcp_rcv_established | 🔥🔥🔥 | S1, L1 | 已有 `_op` |
| tcpstates | tp inet_sock_set_state | 🔥🔥 | L5, S5 | — |
| tcpsynbl | fentry syn_recv_sock | 🔥 | S1 | — |
| **tcptop** | kprobe tcp_sendmsg / cleanup_rbuf | 🔥🔥🔥 | **L6**, S1, L1/X3, L3 | 原地改完又把值 update 回自身：删掉它，T0 级、白拿的收益 |
| tcptracer | k(ret)probe + tcp_set_state | 🔥🔥 | X1, L3, L5 | — |
| **vfsstat** | fentry vfs_* | 🔥🔥🔥 | **S1** | 最典型的 per-CPU 例子 |
| wakeuptime | tp_btf sched_* | 🔥🔥🔥 | S3, S1, L5 | 已有 `_op` |

---

## 4. 假设分类 → DSL v0.2 草案

### 4.1 设计原则

1. **在 v0.1 上增量扩展**，不推翻：`assumption` / `binding` 两个块保持不变，新增语句种类。
2. 新增第三个块 `contract`，专门表达"用户态看什么"。这**改变了** v0.1 的设计决定 (4)（"永远全比，witness 只加前提"）。
   之所以要改：C2/C3/C4/S5 这几类优化本质上就是缩小观察面，靠加前提表达不了。
   为了不让它变成万能后门，每条 contract 都带一条 checker 可以机械检查的**旁证义务**（§4.3）。
3. 每条语句都要能落到 checker 的一个具体动作上：加约束、改变量统一规则、改 map 对应关系，或者排除某个比较项。

### 4.2 语法增量（BNF，接在 `GRAMMAR.bnf` 之后）

```bnf
<program> ::= <opt-assumption-block> <opt-binding-block> <opt-contract-block>

; ---------- assumption：环境前提 ----------
<assumption-statement> ::= <range-assumption> ";"                     ; v0.1
                         | <ignore-assumption> ";"                    ; v0.1
                         | "nofail" <helper-name> ";"                 ; B1
                         | "stable" <side-expression> ";"             ; B2
                         | "absent" <side-expression> ";"             ; B3 map 前置状态
                         | "not_full" <side-expression> ";"           ; B4
                         | "skew" <helper-name> "<=" <number> ";"     ; B5
                         | "invariant" <invariant-subject>
                               "across" <prog-name> "," <prog-name> ";"   ; B6

<invariant-subject> ::= "uid" | "cgroup" | "comm" | "tgid_of_tid"

; ---------- binding：状态对应 ----------
<binding-statement> ::= <original-expression> "=" <optimized-term> ";"   ; v0.1 形状 + 扩展

<optimized-term> ::= <optimized-expression>
                   | <merge-op> "(" <optimized-expression> ")"          ; S1
                   | "argmax" "(" <optimized-expression> "," <field-name> ")"

<merge-op> ::= "sum" | "min" | "max" | "any"

; key 访问器扩展（S2/S3）：在 v0.1 的 "[" <variable> "]" 之外允许 key 函数
<accessor> ::= ... | "[" <key-fn> "]"
<key-fn>   ::= <number>                                   ; 常量 key（单 key 折叠成 array）
             | "truncate" "(" <variable> "," <number> ")"  ; 已有 JSON 语义
             | "stackid" "(" <variable> "." <field-name> ")"
             | "task" "(" <variable> ")"                   ; tid → task_storage

; ---------- contract：观察契约（新块） ----------
<opt-contract-block> ::= "contract" "{" <contract-list> "}" | ε
<contract-statement> ::= "private"  <original-expression> ";"
                       | "cstring"  <original-expression> ";"
                       | "dontcare" <original-expression> ";"
                       | "stale"    <original-expression> ";"
                       | "stream"   <original-expression> "~" <optimized-expression>
                                    <opt-stream-mode> ";"
<opt-stream-mode> ::= "unordered_across_cpu" | ε
```

新增保留字：`nofail stable absent not_full skew invariant across sum min max any argmax
truncate stackid task contract private cstring dontcare stale stream unordered_across_cpu`。
v0.1 的 README 已经提过，如果真有 BPF 字段撞名，就改成上下文关键字。

### 4.3 每条语句的语义和 checker 证明义务

| 语句 | 含义 | checker 怎么用 | 旁证义务 / 风险 |
|---|---|---|---|
| `range`（v0.1） | 输入或 rodata 落在区间内 | 加约束 | 作用于 rodata 时等价于配置特化（C1）；`lower.py` 需要能解析 rodata 名 |
| `nofail H` | helper H 不失败 | H 的失败位固定为 0（`--helper-fail-mode` 的按 witness 版本） | 声明了的就是信任的；报告里要列出来 |
| `stable side.p` | 本次调用内，经由 p 可达的内核内存不变 | 在 §4.4 的地址化内存模型下，同地址的读共享同一个符号；BTF load 和 probe read 共享符号 | 只覆盖单次调用；对 `prev`/`next`/`sk` 这类被锁保护的对象成立 |
| `absent side.M[k]` | 入口时 M 里没有 key k | `key_exists_M_*` 约束为 false | memleak X2 用。需要用户说明理由（内核和用户态追踪互斥） |
| `not_full side.M` | M 未满 | update 的"满"失败分支不可达 | 用来给 hash→lru 的类型变化放行；写出来以后就可以审计 |
| `skew ktime <= ε` | 允许多次取时间合并 | 原程序第 i 次和第 j 次 ktime 之差 ≤ ε，优化版用同一个符号 | 输出里的时间差会有误差，需要用户接受精度 |
| `invariant X across A,B` | X 在程序 A 和 B 两次调用之间不变 | 把 B 中的 X 和 A 中记录的 X 统一成同一个符号 | ⚠️ 对 execsnoop 的 uid 不成立。checker 可以对已知会改变 X 的 hook（比如 exec 改 uid）给出警告 |
| `orig.M[k] = sum(opt.N[k])` | N 是 per-CPU 版本，M 是全局版本 | 把 N 建模成 `cur`（当前 CPU）和 `rest`（不透明）两部分。前提：`orig = cur ⊕ rest`；检查后置：`orig' = cur' ⊕ rest` | 如果程序**读**了聚合值来做分支（比如 biopattern 的 `last_sector`），原程序看到的是 `cur⊕rest`，优化版只看到 `cur` → 自动出反例。正好挡住不可归并的状态 |
| `argmax(opt.N[k], f)` | 按字段 f 取最大的那一行，同组其它字段随它走 | 同上，⊕ 为 argmax | klockstat 用 |
| `any(...)` | 任一 CPU 上的值都可以接受 | ⊕ 定义为不确定选择 | comm 一类字段 |
| `[k-fn]` | key 重编码 | 推广现有的 `map_correspondence`（`original_key` → `optimized_key` 表达式） | 映射必须单射：`stackid` 依赖 STACK_TRACE map 不冲突、不满，需要搭配 `nofail bpf_get_stackid` |
| `task(tid)` | HASH(tid) → TASK_STORAGE | 优化版的 task_storage 建模成以 tid 为 key 的 map | 原 HASH 里会有 task 退出后的残余项 → 搭配 `private` |
| `private orig.M` | 用户态不读 M | M 的最终状态不参与比较 | **义务**：在当前 assumption 下，M 的每一次读都不影响其它被比较的输出；或者存在一个 binding 把它和优化版的状态联系起来。可以静态检查：所有程序对 M 的 lookup 要么不可达，要么结果只流向私有状态 |
| `cstring orig.E.f` | 只比较到第一个 NUL 为止 | 比较 `f[0..strlen]` | 用户态确实只按 C 字符串打印 |
| `dontcare orig.E.f` | 该字段不被消费 | 不比较 | **禁止**用在 padding 上（会泄露内核数据），checker 应拒绝 |
| `stale orig.M[:].f` | 只要是该 key 历史上出现过的值就行 | 把 f 从"必须相等"放宽为"取值来自 orig 的写入集合" | 会改变可观察行为，报告里要高亮 |
| `stream orig.E ~ opt.F` | 两个输出通道记录序列等价 | 比较每次调用发出的 record（字节 + 条数），不管通道是 perf 还是 ringbuf | `unordered_across_cpu`：跨 CPU 的交错顺序不比较 |

### 4.4 必须配套的 checker 改动（不是 DSL，但不改的话 L1/L2/L3 都过不了）

1. **内核内存按地址建模**：`input_probe_read_kernel_v{N}` 改成以 `(基址符号表达式, 偏移, 大小)` 为 key 的符号；
   BTF 指针上的直接 load 也走同一张表。这样做之后：
   - L1（直接 load）、L2（同址重复读）在 `stable` 下自然等价；
   - 现在的不可靠点（同序号读不同字段会被判等价）也随之消失；
   - L3 批量读 = 对同一张表做一次大读再切片，需要 `nofail` 来统一失败粒度。
2. **把 `_check_map_type_consistency` 从"一律拒绝"改成"有 binding 许可才放行"**：
   hash→percpu 需要 `sum/min/max/argmax/any` binding，hash→lru 需要 `not_full`，perf↔ringbuf 需要 `stream`；
   没有许可时保持现在的拒绝行为。两边类型相同时不受影响。

### 4.5 例子

```text
// syscount：不测延迟时删掉 sys_enter 里对 start 的写（C1 + C2）
assumption {
    original.measure_latency in [0, 0];
    optimized.measure_latency in [0, 0];
}
contract {
    private original.start;      // 旁证：measure_latency=0 时没有任何程序 lookup start
}
```

```text
// vfsstat：全局原子数组 → PERCPU_ARRAY（S1）
binding {
    original.stats[:] = sum(optimized.stats[:]);
}
```

```text
// futexctn：值 per-CPU 化，min/max/sum 分字段归并，comm 只在初始化时写（S1 + C3）
binding {
    original.hists[k].slots         = sum(optimized.hists[k].slots);
    original.hists[k].contended     = sum(optimized.hists[k].contended);
    original.hists[k].total_elapsed = sum(optimized.hists[k].total_elapsed);
    original.hists[k].min           = min(optimized.hists[k].min);   // 注意 0 表示“未设置”
    original.hists[k].max           = max(optimized.hists[k].max);
    original.hists[k].comm          = any(optimized.hists[k].comm);
}
contract {
    stale original.hists[:].comm;
}
```

```text
// offcputime：消除 prev 字段的重复读 + 直接 load（L1 + L2）
assumption {
    stable original.prev;
    stable optimized.prev;
}
```

```text
// biostacks：栈数组 key → stackid（S2）
assumption {
    nofail bpf_get_stackid;
}
binding {
    original.hists[k] = optimized.hists[stackid(k.kern_stack)];
}
```

```text
// memleak：内核 tracepoint 内部 enter/exit 融合（X2）
assumption {
    absent original.sizes[tid];   // 内核态与用户态追踪不会同时开
}
```

```text
// statsnoop：去掉 304B 清零（L5 + C4）；perf → ringbuf（S5）
contract {
    cstring original.events.pathname;
    stream  original.events ~ optimized.events unordered_across_cpu;
}
```

```text
// filetop：HASH → LRU_HASH（S4）
assumption {
    not_full original.entries;
}
```

```text
// tcptop：删掉 update 回自身的那一行（L6）——不需要 witness，T0
```

### 4.6 DSL 刻画不了、需要另起机制的部分

- **X1 entry/exit → fexit 融合**：原程序是两次调用，优化版是一次，需要 product program 或者 trace refinement。
  可以预留语法 `fuse original.{k, kret} into optimized.fexit with original.sockets[tid] = optimized.arg.sk;`，
  但它需要的检查器和现在的单次调用检查不是同一种。
- **部署前提**（fentry、task_storage ≥5.11、ringbuf ≥5.8、kfunc、CO-RE 布局连续）：不属于语义等价，
  建议放进 witness 头部的 `requires` 元数据，由 loader 和 evaluator 检查，不交给 solver。
- **并发语义**：checker 是单线程模型。原程序里非原子的 `+=`（biotop、filetop、llcstat、tcptop、hardiqs）本来就有 race，
  S1 反而让结果更准。这一点要在论文里讲清楚：等价是相对于"串行化语义"而言的。

---

## 5. 读代码时发现的问题

1. **`biopattern_op.bpf.c` 不等价**：把 `counters` 改成了 `PERCPU_HASH`，但 `last_sector` 是用来判断相邻两次 IO
   是否连续的跨事件状态。per-CPU 之后，连续 IO 只要在不同 CPU 上完成就会被判成 random。
   走 `verify_mixed_entries` 路径时会被 map 类型一致性检查拒绝（不过拒绝它的理由是"类型变了"，而不是"语义错了"）。
   放宽类型检查后，按 `sum` 语义建模会给出真正的反例。
2. **checker 的内核内存模型对地址不敏感**（§1）：既会误报合法优化，也可能放过字段读错的程序。
3. 原程序本身的问题（优化时要决定保留还是修掉，等价检查需要知道）：
   - `biosnoop` / `biostacks`：`bpf_get_current_comm(&x.comm, sizeof(&x.comm))` 只读 8 字节（`biostacks_aggressive` 已特意保留这个行为）；
   - `syscount`：`start` 只写不删，而且 `measure_latency=false` 时也写；
   - `tcptop`：update 回自身；
   - `memleak`：`combined_allocs` 的 `max_entries=1`（若用户态没有 resize，那就是 bug）；
   - `bashreadline`：perf 输出含未初始化栈字节；`opensnoop`：ringbuf 事件的 `fname.failed` 未初始化；
   - `capable`：delete 之后才读 `ap`。

---

## 6. 建议推进顺序

1. **checker 先补 §4.4**（地址化内核内存、per-CPU/LRU 显式化）——不补的话最普遍的 L1/L2 优化都会被误报，biopattern_op 这种错的反而被放过。
2. **T0/T1 低垂果实**：tcptop（L6）、syscount（C1+C2）、vfsstat/softirqs/cachestat（S1）、
   statsnoop/runqslower（L5）、cpudist/slabratetop（L4）。
3. DSL v0.2 先实现 `stable` / `nofail` / `not_full` / `sum|min|max|any` / `private`：这五条已经能覆盖上表约 80% 的条目。
4. 再做 `task()` / `stackid()` key 函数、`stream`、`stale`。
5. X1（fexit 融合）放在最后，单独设计 product-program 检查。
