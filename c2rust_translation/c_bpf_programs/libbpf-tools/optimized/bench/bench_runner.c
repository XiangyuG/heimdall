/*
 * bench_runner: load a libbpf-tools BPF object, attach the named programs,
 * let a workload run for SECONDS, and report the kernel's own per-program
 * accounting (bpf_prog_info.run_cnt / run_time_ns, needs
 * kernel.bpf_stats_enabled=1).
 *
 * A superset of ../../generic_runner.c that also covers tools the generic
 * runner cannot drive:
 *
 *   -t PROG=TARGET      fentry/fexit: set the attach target before load;
 *                       kprobe/kretprobe: attach to TARGET instead of the
 *                       function named in SEC() (fsdist, fsslower,
 *                       funclatency, ksnoop use placeholder "dummy_*" names)
 *   -P PROG=EV          perf_event program; attach one perf event per online
 *                       CPU. EV is "clock:FREQ" (software cpu-clock sampled
 *                       at FREQ Hz) or "hw:CONFIG:PERIOD" (PERF_TYPE_HARDWARE,
 *                       sample every PERIOD events)
 *   -s VAR=VALUE        set an integer .rodata (const volatile) variable
 *   -m MAP=ENTRIES      set a map's max_entries
 *
 * Output (one line per program, machine-readable):
 *   RESULT <prog> <run_cnt> <run_time_ns>
 * A program that fails to attach is reported as "SKIP <prog> <reason>".
 *
 * usage: bench_runner OBJ.o SECONDS [-t ..] [-P ..] [-s ..] [-m ..] PROG...
 */
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <pthread.h>
#include <unistd.h>

/* Output consumers: every PERF_EVENT_ARRAY / RINGBUF map gets a reader
 * thread, as the real tool would have, so event-emitting programs pay the
 * real output cost (with no reader, perf output fails fast with -ENOENT and
 * ringbuf reservations fail once the ring is full). Records are counted and
 * dropped. */
#define MAX_OUT 16
static struct perf_buffer *pbs[MAX_OUT];
static struct ring_buffer *rb;
static int npbs;
static volatile int stop;
static unsigned long long n_records, n_lost;

static void on_sample(void *ctx, int cpu, void *data, __u32 size) { __sync_fetch_and_add(&n_records, 1); }
static void on_lost(void *ctx, int cpu, __u64 cnt) { __sync_fetch_and_add(&n_lost, cnt); }
static int on_rb(void *ctx, void *data, size_t size) { __sync_fetch_and_add(&n_records, 1); return 0; }

static void *poll_thread(void *arg)
{
	while (!stop) {
		for (int i = 0; i < npbs; i++)
			perf_buffer__poll(pbs[i], 10);
		if (rb)
			ring_buffer__poll(rb, 10);
		if (!npbs && !rb)
			break;
	}
	return NULL;
}

static void setup_consumers(struct bpf_object *obj)
{
	struct bpf_map *m;

	bpf_object__for_each_map(m, obj) {
		int fd = bpf_map__fd(m);

		if (bpf_map__type(m) == BPF_MAP_TYPE_PERF_EVENT_ARRAY && npbs < MAX_OUT) {
			struct perf_buffer_opts o = { .sample_cb = on_sample, .lost_cb = on_lost };
			struct perf_buffer *pb = perf_buffer__new(fd, 64, &o);

			if (!libbpf_get_error(pb))
				pbs[npbs++] = pb;
		} else if (bpf_map__type(m) == BPF_MAP_TYPE_RINGBUF) {
			if (!rb) {
				rb = ring_buffer__new(fd, on_rb, NULL, NULL);
				if (libbpf_get_error(rb))
					rb = NULL;
			} else {
				ring_buffer__add(rb, fd, on_rb, NULL);
			}
		}
	}
}

#define MAX_PROGS	128
#define MAX_OPTS	64
#define MAX_CPUS	512

struct kv {
	char *key;
	char *val;
};

struct prog {
	const char *name;
	struct bpf_program *p;
	struct bpf_link *links[MAX_CPUS];
	int nlinks;
	struct bpf_prog_info before;
	const char *target;	/* -t */
	const char *perf;	/* -P */
};

static struct prog progs[MAX_PROGS];
static int nprogs;
static struct kv targets[MAX_OPTS], perfs[MAX_OPTS], sets[MAX_OPTS], maxents[MAX_OPTS];
static int ntargets, nperfs, nsets, nmaxents;

static void split(char *arg, struct kv *kv)
{
	char *eq = strchr(arg, '=');

	if (!eq) {
		fprintf(stderr, "bad option value '%s' (want KEY=VALUE)\n", arg);
		exit(2);
	}
	*eq = 0;
	kv->key = arg;
	kv->val = eq + 1;
}

static const char *lookup(struct kv *kv, int n, const char *key)
{
	for (int i = 0; i < n; i++)
		if (!strcmp(kv[i].key, key))
			return kv[i].val;
	return NULL;
}

static struct prog *find_prog(const char *name)
{
	for (int i = 0; i < nprogs; i++)
		if (!strcmp(progs[i].name, name))
			return &progs[i];
	return NULL;
}

static int read_info(struct bpf_program *p, struct bpf_prog_info *info)
{
	__u32 len = sizeof(*info);

	memset(info, 0, sizeof(*info));
	return bpf_obj_get_info_by_fd(bpf_program__fd(p), info, &len);
}

/* Patch integer .rodata variables in the object's initial image. */
static int apply_rodata(struct bpf_object *obj)
{
	struct btf *btf = bpf_object__btf(obj);
	struct bpf_map *map;
	const struct btf_type *sec = NULL;
	const struct btf_var_secinfo *vs;
	size_t size;
	char *img;
	int i, j, id, n;

	if (!nsets)
		return 0;
	bpf_object__for_each_map(map, obj) {
		const char *mn = bpf_map__name(map);

		if (strstr(mn, ".rodata"))
			break;
	}
	if (!map || !btf) {
		fprintf(stderr, "-s given but object has no .rodata/BTF\n");
		return -1;
	}
	n = btf__get_nr_types(btf);
	for (id = 1; id <= n; id++) {
		const struct btf_type *t = btf__type_by_id(btf, id);

		if (btf_is_datasec(t) && !strcmp(btf__name_by_offset(btf, t->name_off), ".rodata")) {
			sec = t;
			break;
		}
	}
	if (!sec) {
		fprintf(stderr, "no .rodata DATASEC in BTF\n");
		return -1;
	}
	const void *cur = bpf_map__initial_value(map, &size);

	img = malloc(size);
	memcpy(img, cur, size);
	for (i = 0; i < nsets; i++) {
		bool found = false;
		long long v = strtoll(sets[i].val, NULL, 0);

		vs = btf_var_secinfos(sec);
		for (j = 0; j < btf_vlen(sec); j++, vs++) {
			const struct btf_type *var = btf__type_by_id(btf, vs->type);

			if (strcmp(btf__name_by_offset(btf, var->name_off), sets[i].key))
				continue;
			if (vs->size > 8 || vs->offset + vs->size > size) {
				fprintf(stderr, "rodata var %s not an integer\n", sets[i].key);
				return -1;
			}
			memcpy(img + vs->offset, &v, vs->size);	/* little endian */
			found = true;
		}
		if (!found) {
			fprintf(stderr, "rodata var %s not found\n", sets[i].key);
			return -1;
		}
	}
	return bpf_map__set_initial_value(map, img, size);
}

static int attach_perf(struct prog *pr)
{
	struct perf_event_attr attr = { .size = sizeof(attr) };
	char spec[64];
	int ncpu = libbpf_num_possible_cpus();

	snprintf(spec, sizeof(spec), "%s", pr->perf);
	if (!strncmp(spec, "clock:", 6)) {
		attr.type = PERF_TYPE_SOFTWARE;
		attr.config = PERF_COUNT_SW_CPU_CLOCK;
		attr.freq = 1;
		attr.sample_freq = strtoull(spec + 6, NULL, 0);
	} else if (!strncmp(spec, "hw:", 3)) {
		char *c = spec + 3, *per = strchr(c, ':');

		if (!per)
			return -EINVAL;
		*per++ = 0;
		attr.type = PERF_TYPE_HARDWARE;
		attr.config = strtoull(c, NULL, 0);
		attr.sample_period = strtoull(per, NULL, 0);
	} else {
		return -EINVAL;
	}
	for (int cpu = 0; cpu < ncpu && cpu < MAX_CPUS; cpu++) {
		int fd = syscall(__NR_perf_event_open, &attr, -1, cpu, -1, PERF_FLAG_FD_CLOEXEC);
		struct bpf_link *l;

		if (fd < 0)
			continue;	/* offline CPU */
		l = bpf_program__attach_perf_event(pr->p, fd);
		if (libbpf_get_error(l)) {
			close(fd);
			return (int)libbpf_get_error(l);
		}
		pr->links[pr->nlinks++] = l;
	}
	return pr->nlinks ? 0 : -ENODEV;
}

static int attach_one(struct prog *pr)
{
	struct bpf_link *l;
	enum bpf_prog_type t = bpf_program__get_type(pr->p);

	if (pr->perf)
		return attach_perf(pr);
	if (pr->target && t == BPF_PROG_TYPE_KPROBE) {
		const char *sec = bpf_program__section_name(pr->p);
		bool ret = !strncmp(sec, "kretprobe", 9);

		l = bpf_program__attach_kprobe(pr->p, ret, pr->target);
	} else {
		l = bpf_program__attach(pr->p);
	}
	if (libbpf_get_error(l))
		return (int)libbpf_get_error(l);
	pr->links[pr->nlinks++] = l;
	return 0;
}

int main(int argc, char **argv)
{
	struct bpf_object *obj;
	struct bpf_program *p;
	struct bpf_map *m;
	int seconds, opt, attached = 0;

	if (argc < 4) {
		fprintf(stderr, "usage: %s OBJ.o SECONDS [-t P=T] [-P P=EV] [-s V=N] [-m M=N] PROG...\n",
			argv[0]);
		return 2;
	}
	const char *path = argv[1];

	seconds = atoi(argv[2]);	/* 0: load + attach + report, no wait */
	optind = 3;
	while ((opt = getopt(argc, argv, "t:P:s:m:")) != -1) {
		switch (opt) {
		case 't': split(optarg, &targets[ntargets++]); break;
		case 'P': split(optarg, &perfs[nperfs++]); break;
		case 's': split(optarg, &sets[nsets++]); break;
		case 'm': split(optarg, &maxents[nmaxents++]); break;
		default: return 2;
		}
	}
	for (; optind < argc && nprogs < MAX_PROGS; optind++) {
		progs[nprogs].name = argv[optind];
		progs[nprogs].target = lookup(targets, ntargets, argv[optind]);
		progs[nprogs].perf = lookup(perfs, nperfs, argv[optind]);
		nprogs++;
	}

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	obj = bpf_object__open_file(path, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "failed to open %s\n", path);
		return 1;
	}
	bpf_object__for_each_program(p, obj) {
		struct prog *pr = find_prog(bpf_program__name(p));

		bpf_program__set_autoload(p, pr != NULL);
		if (!pr)
			continue;
		pr->p = p;
		if (pr->target) {
			enum bpf_prog_type t = bpf_program__get_type(p);

			if (t == BPF_PROG_TYPE_TRACING || t == BPF_PROG_TYPE_LSM)
				bpf_program__set_attach_target(p, 0, pr->target);
		}
	}
	bpf_object__for_each_map(m, obj) {
		const char *v = lookup(maxents, nmaxents, bpf_map__name(m));

		if (v)
			bpf_map__set_max_entries(m, strtoul(v, NULL, 0));
		if (bpf_map__type(m) == BPF_MAP_TYPE_STACK_TRACE) {
			if (!bpf_map__value_size(m))
				bpf_map__set_value_size(m, 127 * sizeof(__u64));
			if (!bpf_map__max_entries(m))
				bpf_map__set_max_entries(m, 10240);
		}
		/* maps sized by userspace at runtime (e.g. per-CPU arrays of
		 * nr_cpus entries) default to 0 in some tools */
		if (!bpf_map__max_entries(m) && bpf_map__type(m) != BPF_MAP_TYPE_RINGBUF &&
		    bpf_map__type(m) != BPF_MAP_TYPE_PERF_EVENT_ARRAY &&
		    bpf_map__type(m) != BPF_MAP_TYPE_TASK_STORAGE &&
		    bpf_map__type(m) != BPF_MAP_TYPE_SK_STORAGE &&
		    bpf_map__type(m) != BPF_MAP_TYPE_INODE_STORAGE)
			bpf_map__set_max_entries(m, 10240);
	}
	if (apply_rodata(obj))
		return 1;
	if (bpf_object__load(obj)) {
		fprintf(stderr, "failed to load %s\n", path);
		return 1;
	}
	/* consumers first: perf_buffer__new() does a perf_event_open() per CPU
	 * (capability checks, allocations), which must not land inside the
	 * measured window of the programs being attached below */
	pthread_t poller;

	setup_consumers(obj);
	pthread_create(&poller, NULL, poll_thread, NULL);

	for (int i = 0; i < nprogs; i++) {
		struct prog *pr = &progs[i];
		int err;

		if (!pr->p) {
			printf("SKIP %s not-in-object\n", pr->name);
			continue;
		}
		err = attach_one(pr);
		if (err) {
			printf("SKIP %s attach:%s\n", pr->name, strerror(-err));
			continue;
		}
		read_info(pr->p, &pr->before);
		attached++;
	}
	if (!attached) {
		fprintf(stderr, "nothing attached\n");
		return 1;
	}
	fflush(stdout);
	sleep(seconds);
	for (int i = 0; i < nprogs; i++) {
		struct prog *pr = &progs[i];
		struct bpf_prog_info after;

		if (!pr->nlinks)
			continue;
		read_info(pr->p, &after);
		printf("RESULT %s %llu %llu\n", pr->name,
		       (unsigned long long)(after.run_cnt - pr->before.run_cnt),
		       (unsigned long long)(after.run_time_ns - pr->before.run_time_ns));
	}
	stop = 1;
	pthread_join(poller, NULL);
	printf("OUTPUT records=%llu lost=%llu\n", n_records, n_lost);
	for (int i = 0; i < nprogs; i++)
		for (int j = 0; j < progs[i].nlinks; j++)
			bpf_link__destroy(progs[i].links[j]);
	bpf_object__close(obj);
	return 0;
}
