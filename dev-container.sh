#!/bin/bash

docker run \
	-d --name libafldev \
    -v /sn640/fuzzerlog/LibAFL:/libafl \
	-v /sn640/fuzzerlog/fuzzer-log-lib:/sn640/fuzzerlog/fuzzer-log-lib \
	--shm-size=2g \
	--cap-add SYS_NICE \
	--cap-add SYS_PTRACE \
	-e FUZZ_OUTSIDE_EXPERIMENT=1 \
	-e FORCE_LOCAL=1 \
	-e TRIAL_ID=1 \
	-e FUZZER=libafl_latest \
	-e BENCHMARK=sqlite3_ossfuzz \
	-e FUZZ_TARGET=ossfuzz \
	-e DEBUG_BUILDER=1 \
	--entrypoint "/bin/bash" \
	-it gcr.io/fuzzbench/builders/libafl_latest/sqlite3_ossfuzz
