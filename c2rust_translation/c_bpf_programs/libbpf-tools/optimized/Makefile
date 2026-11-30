# Build the optimized BPF objects (build/<tool>.opt.o) and the originals
# (build/<tool>.orig.o) with identical flags, plus the benchmark runner.
#   make            # everything
#   make bench      # build + run the full benchmark (needs sudo)
CLANG   ?= clang
BPFCFLAGS := -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu \
	     -O2 -g -Wall -Wno-unused-function -Wno-unused-variable -I..
SRCS    := $(wildcard *.bpf.c)
TOOLS   := $(SRCS:.bpf.c=)
OPT     := $(patsubst %,bench/build/%.opt.o,$(TOOLS))
ORIG    := $(patsubst %,bench/build/%.orig.o,$(TOOLS))

.PHONY: all clean bench
all: $(OPT) $(ORIG) bench/bench_runner

bench/build/%.opt.o: %.bpf.c opt_common.bpf.h
	@mkdir -p bench/build
	$(CLANG) $(BPFCFLAGS) -c $< -o $@

bench/build/%.orig.o: ../%.bpf.c
	@mkdir -p bench/build
	$(CLANG) $(BPFCFLAGS) -c $< -o $@

bench/bench_runner: bench/bench_runner.c
	$(CC) -O2 -Wall -o $@ $< -lbpf -lelf -lz -lpthread

bench: all
	cd bench && sudo python3 bench.py

clean:
	rm -rf bench/build bench/bench_runner
