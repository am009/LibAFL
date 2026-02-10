#!/bin/bash

set -e

export LIBAFL_EDGES_MAP_SIZE=2621440
cd fuzzers/inprocess/fuzzbench
PATH="/root/.cargo/bin/:$PATH" cargo build --profile release-fuzzbench --features no_link_main

cd /src/sqlite3
rm -r bld
fuzzer_build
