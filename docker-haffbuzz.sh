#!/bin/bash
docker run \
    --cpus=1 \
    --shm-size=2g \
    --cap-add SYS_NICE \
    --cap-add SYS_PTRACE \
    -e FUZZ_OUTSIDE_EXPERIMENT=1 \
    -e FORCE_LOCAL=1 \
    -e TRIAL_ID=1 \
    -e FUZZER=libafl_log \
    -e BENCHMARK=harfbuzz_hb-shape-fuzzer \
    -e FUZZ_TARGET=hb-shape-fuzzer \
    -e DEBUG_BUILDER=1 \
    --entrypoint "/bin/bash" \
    -v .:/libafl \
    -d gcr.io/fuzzbench/builders/libafl_log/harfbuzz_hb-shape-fuzzer -c "sleep infinity"

# cd /libafl/fuzzers/inprocess/fuzzbench
# clang -c stub_rt.c; ar r /stub_rt.a stub_rt.o; 
# unset CFLAGS CXXFLAGS; export LIBAFL_EDGES_MAP_SIZE=2621440; PATH="/root/.cargo/bin/:$PATH" cargo build --features no_link_main
# unset CFLAGS CXXFLAGS; export LIBAFL_EDGES_MAP_SIZE=2621440; PATH="/root/.cargo/bin/:$PATH" cargo build --profile release-fuzzbench --features no_link_main

# cd /src/harfbuzz/; fuzzer_build

# LIBAFL_MOPT_DEBUG=1 LIBAFL_FUZZBENCH_DEBUG=1 /out/hb-shape-fuzzer -o /out/corpus -i /out/seeds
# pkill hb-shape-fuzzer