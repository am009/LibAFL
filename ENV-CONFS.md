
LibAFL的基础fuzzer在fuzzers/libafl_log

配置环境变量:
- 种子保留原因:
  - 禁用考虑bin-count, LIBAFL_IGNORE_HITCOUNT_NOVELTY=1, libafl_no_bin
- 种子调度策略:
  - 禁用倾向于更短的种子, LIBAFL_IGNORE_LEN_PENALTY=1, libafl_sched_no_short
  - 禁用倾向于coverage更多的种子, LIBAFL_IGNORE_COVERAGE_WEIGHT=1, libafl_sched_no_cov
  - 禁用倾向于执行时间更快的种子, LIBAFL_IGNORE_TIME_PENALTY=1, libafl_sched_no_faster
- Mutator调度策略:
  - 禁用MOpt策略, LIBAFL_DISABLE_MOPT=1, libafl_no_mopt
- Mutator类别:  
```
  │            环境变量             │    禁用的类别    │
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_BITFLIP          │ bitflip          │ libafl_mut_no_bitflip
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_ARITH            │ arith            │ libafl_mut_no_arith
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_INTERESTING      │ interesting      │ libafl_mut_no_interesting
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_DICT_EXTRA       │ dict_extra       │ libafl_mut_no_dict_extra
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_CMPLOG_AUTO_DICT │ cmplog_auto_dict │ libafl_mut_no_cmplog
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_RANDOM_BYTES     │ random_bytes     │ libafl_mut_no_random_bytes
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_STRUCTURAL_BYTES │ structural_bytes │ libafl_mut_no_structural_bytes
  ├─────────────────────────────────┼──────────────────┤
  │ LIBAFL_DISABLE_SPLICE           │ splice           │ libafl_mut_no_splice
```
