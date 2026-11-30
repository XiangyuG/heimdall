# libbpf-tools 激进优化版本

本目录对 `../` 下的 libbpf-tools eBPF 程序做了激进优化，每个文件对应一个 `../<tool>.bpf.c`。
程序名（SEC 入口函数名）保持不变，输出的事件布局基本也不变。
每个文件头部的注释列出了这次用到的优化，标签沿用 `../OPTIMIZATION_CATALOG.md` 里的分类。
**每个标签的例子和每个程序的代码 diff 见 `OPTIMIZATIONS.md`**，完整 diff 在 `diffs/`。
英文版的分类整理（门槛 Tier T0–T5、类别 L/S/C/X、每类优化的效果）见 `TAXONOMY.md`。

| 标签 | 含义 |
|---|---|
| L1 | BTF 指针或 tracepoint ctx 上，用直接 load 代替 `bpf_probe_read_kernel`/`BPF_CORE_READ` |
| L2 | 消除重复读 |
| L4 | 便宜的过滤条件前移 |
| L5 | 去掉不必要的 `= {}` 清零 |
| L6 | 精简 map 操作：删掉写回自身的 update；未命中时用一次 `NOEXIST` 插入最终值 |
| L7 | 强制 inline、常量折叠 |
| L8 | 定长 probe read 改为 `_str` 读 |
| S1 | 全局原子计数改为按 CPU 分片：`.bss` 里 `[cpu]` 行或 PERCPU map，用普通加法 |
| S2 | key 重编码，或合并以同一个 key 索引的私有 map |
| S3 | 以 tid/sk 为 key 的 HASH 改为 `TASK_STORAGE`/`SK_STORAGE` |
| S4 | HASH 改为 LRU |
| S5 | perf buffer 改为 ringbuf，并在 reserve 出来的空间里原地构造事件 |
| C1 | 按 rodata 配置特化 |
| C2 | 删除私有状态上的死写 |
| C3 | comm 只在插入时记录 |
| C4 | 字符串 NUL 之后的字节和 IPv4 地址的高位字节不再保证与原版相同 |
| C6 | 删掉 exit 处重复的过滤 |
| X1 | kprobe+kretprobe 合并成一个 fexit |
| X3 | kprobe/tracepoint 改为 fentry/tp_btf |

`opt_common.bpf.h` 里是公共 helper：按 CPU 分片（`shard_id`/`SHARD_ADD`）、task-storage 时间戳、
`log2_u64`、BTF 版的 `get_disk` 和 `task_state`。

## 怎么跑

```sh
make                                   # 原版和优化版用同样的 flags 编译到 bench/build/，同时编译 bench_runner
sudo python3 bench/check_load.py       # 原版能加载的程序，优化版也必须都能加载
cd bench && sudo python3 bench.py --seconds 5 --reps 5 --tag final
python3 report.py results/compare_final.json > results/summary.md
```

需要 `kernel.bpf_stats_enabled=1`。

## 测量方法

- 指标是内核自己统计的 `run_time_ns / run_cnt`，即每次运行的 ns，来自 `bpf_prog_info`。
- 每个工具使用同一个 workload，原版和优化版交替跑 5 轮，每轮 5 秒（A B A B …）。
- 工具级加速比按**原版的事件构成**加权：Σ cnt_orig·ns_orig / Σ cnt_orig·ns_opt。
- `bench_runner` 的做法：
  - 给每个 perf buffer 或 ringbuf 配一个真实的消费线程。没有消费者时 perf 输出会立即失败，原版的开销会被严重低估。
  - 消费者在挂载程序**之前**创建，避免 `perf_event_open` 本身被算进测量窗口。
  - 支持 `-t` 改挂载目标、`-P` 挂 perf_event 程序、`-s` 设置 rodata。
- 块设备类 workload 用的是 `/dev/shm` 上的 loop 设备（O_DIRECT），每秒几万次 IO。
  机械盘只有每秒几百次 IO，每次运行都是冷缓存，测不出逻辑上的差别。
- 测量注意事项：
  - ns/run **只计 BPF 程序体本身**，不包括 kprobe/kretprobe 的 trap 和 trampoline 开销。
    所以 X1/X3（kprobe 改 fentry/fexit）带来的真实系统级收益比表里体现的更大。
  - bpf_stats 自身每次运行约有 20–30ns 的固定开销，同样会让加速比被低估。
  - records 列在两个版本之间基本一致，可以作为输出没有丢失的粗略检查。
    条数不同的情况，都是因为优化版开销更低、workload 跑得更快。

## 结果（Ubuntu 22.04，kernel 5.15.0-198，16 核，clang 14，libbpf 0.5）

40 个工具：几何平均 **1.57×**，中位数 1.44×，范围 0.98×–3.52×。
每个程序各自的数字见 `bench/results/summary.md`，原始数据在 `bench/results/compare_final.json`。

| tool | original ns/event | optimized ns/event | speedup | per-rep range | events (orig) |
|---|---:|---:|---:|---:|---:|
| capable | 1097 | 312 | **3.52x** | 3.47-3.59 | 32,888,671 |
| syscount | 171 | 49 | **3.46x** | 3.23-3.68 | 174,629,357 |
| runqslower | 1086 | 342 | **3.17x** | 3.14-3.21 | 5,848,445 |
| statsnoop | 1205 | 389 | **3.10x** | 3.05-3.17 | 33,167,930 |
| fsslower | 1218 | 466 | **2.61x** | 2.49-2.68 | 29,999,735 |
| filetop | 277 | 117 | **2.37x** | 2.08-2.54 | 25,422,147 |
| cpudist | 968 | 426 | **2.27x** | 2.22-2.32 | 71,388 |
| runqlat | 858 | 384 | **2.24x** | 2.19-2.25 | 105,358 |
| cachestat | 79 | 38 | **2.05x** | 1.81-2.10 | 28,672,806 |
| funclatency | 271 | 133 | **2.03x** | 1.96-2.06 | 26,693,920 |
| fsdist | 247 | 122 | **2.02x** | 1.89-2.14 | 47,889,891 |
| slabratetop | 119 | 60 | **1.99x** | 1.88-2.09 | 60,934,423 |
| tcprtt | 1260 | 698 | **1.81x** | 1.78-1.83 | 26,586 |
| tcpconnect | 6949 | 4007 | **1.73x** | 1.66-1.91 | 18,412 |
| biosnoop | 1436 | 848 | **1.69x** | 1.62-1.83 | 11,083,473 |
| vfsstat | 74 | 44 | **1.68x** | 1.63-1.63 | 29,415,391 |
| biopattern | 186 | 112 | **1.66x** | 1.57-1.76 | 5,509,243 |
| hardiqs | 660 | 419 | **1.57x** | 1.41-1.80 | 18,846 |
| syncsnoop | 9481 | 6494 | **1.46x** | 1.44-1.48 | 815 |
| solisten | 11357 | 7801 | **1.46x** | 1.44-1.47 | 2,446 |
| exitsnoop | 5096 | 3567 | **1.43x** | 1.34-1.65 | 154,405 |
| biotop | 786 | 552 | **1.42x** | 1.26-1.56 | 13,809,594 |
| tcptracer | 3755 | 2767 | **1.36x** | 1.28-1.55 | 129,674 |
| tcptop | 3736 | 2962 | **1.26x** | 1.18-1.34 | 18,683 |
| tcplife | 3243 | 2585 | **1.25x** | 1.16-1.31 | 90,936 |
| llcstat | 231 | 184 | **1.25x** | 1.19-1.29 | 2,974,998 |
| tcpstates | 7296 | 5826 | **1.25x** | 1.19-1.39 | 90,660 |
| bitesize | 242 | 199 | **1.22x** | 1.18-1.30 | 5,462,279 |
| offcputime | 5203 | 4322 | **1.20x** | 1.10-1.26 | 69,995 |
| wakeuptime | 1735 | 1447 | **1.20x** | 1.19-1.21 | 98,738 |
| execsnoop | 4356 | 3643 | **1.20x** | 1.13-1.39 | 314,702 |
| tcpconnlat | 2109 | 1813 | **1.16x** | 1.11-1.21 | 74,749 |
| cpufreq | 80 | 71 | **1.13x** | 1.07-1.19 | 399,600 |
| biostacks | 1678 | 1485 | **1.13x** | 1.04-1.23 | 8,937,521 |
| futexctn | 598 | 573 | **1.04x** | 0.98-1.08 | 339,166 |
| tcpsynbl | 1728 | 1684 | **1.03x** | 0.99-1.06 | 9,138 |
| biolatency | 657 | 646 | **1.02x** | 0.86-1.20 | 12,444,373 |
| profile | 1569 | 1553 | **1.01x** | 0.99-1.03 | 399,600 |
| mountsnoop | 5760 | 5730 | **1.01x** | 0.96-1.04 | 1,966 |
| klockstat | 1574 | 1611 | **0.98x** | 0.89-1.01 | 59,672 |

40 tools. Geometric-mean speedup **1.57x**, median 1.44x, min 0.98x, max 3.52x.

## 用户态需要的改动（这些优化会改变 map 或输出的形态）

- **S1 分片**：`.bss` 数组多了一维 `[cpu]`，或者 map 变成 PERCPU，需要在用户态按 CPU 求和。
  涉及 vfsstat、cachestat、syscount、fsdist、funclatency、runqlat、cpudist、biolatency、tcprtt
  （这四个是默认模式下的 `hist_all`）、cpufreq、slabratetop、bitesize、biotop、tcpsynbl、
  biostacks、softirqs、runqlen、numamove。
- **S5 ringbuf**：用户态要把 `perf_buffer__new` 换成 `ring_buffer__new`。
- **hardiqs**：key 从 name 改成 irqaction 指针，用户态需要把同名的行合并。
- **biostacks**：key 里的栈改成 stackid，需要通过 stack map 反查。
- **私有 map 合并或改为 storage**：例如 biosnoop/biotop/tcplife 的两个 map 合成了一个。
  这些 map 用户态本来就不读，不需要改。

## 会改变可观察行为的地方（需要你确认能接受）

- **C3**：futexctn 和 llcstat 的 comm 只在 key 第一次插入时记录。进程之后改名的话，显示的是旧名字。
- **C4**：statsnoop 的 pathname 在 NUL 之后的字节不再清零。
  tcpstates 的 IPv4 地址高 12 字节填 0；原版那里是从 struct sock 越界读到的相邻字段，用户态只打印前 4 字节。
- **C6**：funclatency 的 exit 不再重复检查 cgroup。
- **X1**：tcpconnect、tcptracer、capable、bindsnoop 的 pid/uid 过滤从 entry 挪到了 exit，两者是同一个 task。
  execsnoop 的 uid 过滤**没有**动，因为 setuid exec 会改变 uid。
- **S4**：filetop 改成 LRU，只有表满时行为才不同。
- biopattern **刻意没有**做 per-CPU。`last_sector` 是跨事件的顺序状态，`../biopattern_op.bpf.c` 那样做是错的。

这些优化**没有**用 `verify_*.py` 做符号等价检查。大部分 S/C/X 类变换超出了现有 checker 的能力，
见 `../OPTIMIZATION_CATALOG.md` §1、§4。

## 没有测量的程序

| 程序 | 状态 |
|---|---|
| softirqs | 已优化。原版的 exit 程序在 5.15 上过不了 verifier（unbounded access）；优化版 4/4 都能加载，但没有基线可以对比 |
| runqlen, bindsnoop | 已优化。原版依赖本仓库 `core_fixes.bpf.h` 缺少的 helper，加载不了；优化版补上了这些 helper，全部能加载 |
| sigsnoop | 已优化。原版和优化版都依赖 weak kfunc，libbpf 0.5 不支持，都加载不了 |
| drsnoop, oomkill, mdflush, numamove | 已优化，能加载。但这台机器上没有对应事件：没有 direct reclaim、OOM、md 设备，也只有一个 NUMA 节点 |
| ksnoop | 没有优化（需要用户态写入 trace 配置才会工作） |
| bashreadline, filelife, gethostlatency, javagc, memleak, opensnoop, readahead, tcpktlat | 原版在这里编译不了：缺 `compat.bpf.h`/`path_helpers.bpf.h`，或者 libbpf 0.5 的宏不够新，vmlinux.h 也不匹配 |

## 每个程序的优化

| 程序 | 做了什么 |
|---|---|
| capable | kprobe+kretprobe 合并成一个 fexit，去掉 `start` 表的 update/lookup/delete（X1）；perf 改 ringbuf（S5） |
| syscount | 默认不测延迟时，sys_enter 直接返回，不再每次 syscall 都写一次 `start` hash（C1+C2）；`data` 改为 PERCPU_HASH，用普通加法代替原子操作（S1）；先做过滤，再调 cgroup helper（L4） |
| runqslower | `start` 改为 TASK_STORAGE（S3）；perf 改 ringbuf，原地写事件（S5）；comm/pid 直接 load（L1）；去掉 48B 的清零（L5） |
| statsnoop | `values` 改为 TASK_STORAGE（S3）；ringbuf 原地写，省掉每次 304B 的清零和拷贝（S5+L5）；pathname 尾部不清零（C4） |
| fsslower | `starts` 改为 TASK_STORAGE（S3）；ringbuf 原地写（S5）；fexit 直接从参数里拿 file 和 dentry 名（L1） |
| filetop | kprobe 改 fentry，inode 字段直接 load，命中路径上没有 probe read（原版 9 次）（X3+L1）；改为 LRU（S4）；filename 改为 256B 的 `_str` 读（L8）；未命中时一次 NOEXIST 插入（L6） |
| cpudist | 先过滤 cgroup，再读字段（L4）；`start` 改为 TASK_STORAGE（S3）；默认模式下直方图按 CPU 分片（C1+S1） |
| runqlat | `start` 改为 TASK_STORAGE（S3）；tp_btf 直接 load（L1）；默认模式下直方图分片 `hist_all[cpu]`（C1+S2+S1） |
| cachestat | 3 个全局原子计数改为每 CPU 一个 64B 行（S1） |
| funclatency | `starts` 改为 TASK_STORAGE（S3）；直方图分片（S1）；exit 不再重复检查 cgroup（C6） |
| fsdist | `starts` 改为 TASK_STORAGE（S3）；`hists[cpu][op]` 分片（S1）；`probe_return` 强制 inline（L7） |
| slabratetop | kprobe 改 fentry，`cachep->name/size` 直接 load（X3+L1）；改为 PERCPU_HASH（S1）；先过滤 pid（L4）；未命中时一次插入（L6） |
| tcprtt | `bpf_skc_to_tcp_sock` 之后全部直接 load（L1）；默认模式下直方图分片（C1+S1） |
| tcpconnect | kprobe+kretprobe 合并成一个 fexit（X1）；直接 load（L1）；ringbuf（S5） |
| biosnoop | `infobyreq` 和 `start` 合并成一个 map，complete 路径上 hash 操作从 4 次减为 2 次（S2）；ringbuf（S5）；直接 load（L1） |
| vfsstat | 全局原子数组改为 `stats[cpu][8]`，每 CPU 一个 cache line（S1） |
| biopattern | ctx 直接 load（L1）；未命中时一次插入（L6）。故意不做 per-CPU |
| hardiqs | `start` 从 PERCPU_ARRAY 改为 `.bss` 槽位（S1）；key 从 name 改为 action 指针，热路径上不再做 str read（S2） |
| syncsnoop | ringbuf 原地写（S5） |
| solisten | fexit 直接 load（L1）；ringbuf（S5） |
| exitsnoop | 用 `get_current_task_btf` 直接读 exit_code/start_time/ppid（L1）；ringbuf（S5） |
| biotop | kprobe 改 fentry，直接 load（X3+L1）；两个以 request 为 key 的 map 合并（S2）；`counts` 改为 PERCPU_HASH（S1） |
| tcptracer | connect 的 kprobe+kretprobe 合并成 fexit（X1）；close、set_state、accept 改用 fentry/fexit 直接 load（X3+L1）；ringbuf（S5） |
| tcptop | 删掉把值写回自身的 `update(BPF_EXIST)`（L6）；kprobe 改 fentry，直接 load（X3+L1） |
| tcplife | 改为 tp_btf（X3）；`birth`+`idents` 合并成一个 SK_STORAGE（S3+S2）；ringbuf（S5） |
| llcstat | 未命中时一次插入，comm 只在插入时写（L6+C3） |
| tcpstates | 改为 tp_btf（X3）；`timestamps` 改为 SK_STORAGE（S3）；ringbuf（S5）；IPv4 高位字节填 0（C4） |
| bitesize | 改为 PERCPU_HASH（S1）；未命中时一次插入（L6） |
| offcputime | `start` 改为 TASK_STORAGE（S3）；prev 的字段各只读一次并直接 load（L1+L2）；`info` 先 lookup，未命中才插入（L6） |
| wakeuptime | `start` 改为 TASK_STORAGE（S3）；comm 直接拷贝（L1）；`counts` 未命中时一次插入（L6） |
| execsnoop | ppid 直接 load（L1）；ringbuf（S5）。7.8KB 的模板拷贝去不掉 |
| tcpconnlat | fentry 路径上 state 等字段直接 load（L1）；`start` 改为 SK_STORAGE（S3）；ringbuf（S5） |
| cpufreq | `syswide` 分片（S1）；先检查频率再调 helper（L4） |
| biostacks | 栈数组 key 改为 stackid（S2）；PERCPU_HASH（S1）；直接 load（L1）。与 `../biostacks_aggressive.bpf.c` 相同 |
| futexctn | `start` 改为 TASK_STORAGE（S3）；per-thread 模式下 key 只有一个写者，7 次原子操作改为普通读写；comm 只在插入时写（C3） |
| tcpsynbl | 改为 PERCPU_HASH（S1）；未命中时一次插入（L6） |
| biolatency | tp_btf 直接 load（L1）；默认模式下直方图分片（C1+S1）。瓶颈在以 rq 为 key 的 `start` hash，没有可以替代它的本地存储 |
| profile | 未命中时一次插入（L6）；key 不清零（L5）。两次 `get_stackid` 是主要开销 |
| mountsnoop | `args` 改为 TASK_STORAGE（S3）；mnt_ns 直接 load（L1） |
| klockstat | `task_states` 改为 TASK_STORAGE（S3）；per-thread 模式下去掉原子操作。`get_stackid` 是主要开销 |
| softirqs\* | 计数和直方图按 CPU 分片（S1）；`start` 改为 `.bss` 槽位；给下标加掩码，修复了原版过不了 verifier 的问题 |
| runqlen\* | `hists[0]` 原子计数分片（S1）；直接 load（L1）；补上缺失的 helper |
| bindsnoop\* | kprobe+kretprobe 合并成 fexit（X1）；只在需要时才查 `ports` 表（L4）；ringbuf（S5） |
| sigsnoop\* | signal_generate 直接从 ctx 读 comm，不再走 kfunc 查找（L1）；TASK_STORAGE（S3）；ringbuf（S5） |
| drsnoop\*, numamove\* | TASK_STORAGE（S3）；ringbuf 或分片 |
| oomkill\*, mdflush\* | 改用 fentry 直接 load，或改用 ringbuf |

\* 表示没有测量（原因见上一节）。
