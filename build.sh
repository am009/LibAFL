#!/bin/bash

set -e

export FUZZERLOGLIB=/usr/local/lib/libfuzzerlog.so
export LIBAFL_EDGES_MAP_SIZE=2621440
cd fuzzers/inprocess/fuzzbench
PATH="/root/.cargo/bin/:$PATH" cargo build --features no_link_main
rm -r target/release-fuzzbench
cp -r target/debug target/release-fuzzbench

cd /src/sqlite3
rm -r bld
fuzzer_build
