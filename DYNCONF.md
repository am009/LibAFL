# DynConf: 动态策略配置

## 概述

DynConf 使用 epsilon-greedy 方法在 fuzzing 过程中动态调整 4 个非 mutator 策略标志。核心思想：90% 时间利用当前最优配置（exploit），10% 时间探索随机变化（explore），如果探索效果更好就采纳，否则回退。

这 4 个标志不涉及 mutator 选择（mutator 由 MOpt 管理），而是控制 seed 调度的评分逻辑：

| 标志 | 环境变量 | 开启时的效果 |
|------|---------|-------------|
| `IGNORE_HITCOUNT_NOVELTY` | `LIBAFL_IGNORE_HITCOUNT_NOVELTY` | 只关注新 edge，忽略 hitcount 变化 |
| `IGNORE_LEN_PENALTY` | `LIBAFL_IGNORE_LEN_PENALTY` | seed 不因长度被惩罚 |
| `IGNORE_TIME_PENALTY` | `LIBAFL_IGNORE_TIME_PENALTY` | seed 不因执行时间被惩罚 |
| `IGNORE_COVERAGE_WEIGHT` | `LIBAFL_IGNORE_COVERAGE_WEIGHT` | seed 不因覆盖独特 edge 被加权 |

## 算法机制

### Explore/Exploit 循环

每个 cycle 由一个 exploit 窗口和一个 explore 窗口组成：

```
[EXPLOIT 90% 执行量] → [EXPLORE 10% 执行量] → 评估 → 重复
```

1. **EXPLOIT 阶段**（cycle 的 90%）：使用当前最优配置运行，记录基线性能 `baseline_rate = new_corpus_entries / execs`
2. **EXPLORE 阶段**（cycle 的 10%）：随机选择 4 个 flag 中的一个，翻转其值，测量同样的性能指标 `explore_rate`
3. **评估**：
   - 如果 `explore_rate > baseline_rate` → 采纳（ADOPT），保留翻转后的值
   - 否则 → 回退（REVERT），恢复翻转前的值
4. 进入下一个 cycle

### 性能指标

使用 `new_corpus_entries / executions` 作为性能指标，即单位执行量的语料库增长率。简单但有效，不需要额外的 instrumentation。corpus count 使用 saturating subtraction 处理 corpus pruning 的情况。

### Cycle 大小配置

通过 `LIBAFL_DYNCONF_CYCLE` 环境变量配置总 cycle 大小（默认 500000 次执行）：

| 场景 | 配置 | Exploit 窗口 | Explore 窗口 |
|------|------|-------------|-------------|
| 快速目标 | `LIBAFL_DYNCONF_CYCLE=100000` | 90K | 10K |
| 默认 | `LIBAFL_DYNCONF_CYCLE=500000` | 450K | 50K |
| 慢速目标 | `LIBAFL_DYNCONF_CYCLE=2000000` | 1.8M | 200K |

## 架构设计

### 与现有组件的关系

DynConfStage 作为独立 stage 加入 stage tuple，与 power stage 等没有直接交互。影响通过全局 AtomicBool flag 间接传递到 scheduler 层：

```
DynConfStage                         StdPowerMutationalStage
     │                                         │
     │ 翻转 AtomicBool flags                    │ 调用 compute() 计算 mutation 数量
     ▼                                         ▼
┌──────────────────────────────────────────────────┐
│  LenTimeMulTestcasePenalty::compute()            │  ← 读取 should_ignore_len/time
│  CorpusWeightTestcaseScore::compute()            │  ← 读取 should_ignore_time/coverage
│  should_ignore_hitcount_novelty()                │  ← 读取 hitcount novelty flag
└──────────────────────────────────────────────────┘
                      │
                      ▼
            StdWeightedScheduler
            (决定选哪个 seed，分配多少 power)
```

- `DynConfStage::perform()` 每次 `fuzz_one()` 调用时做 O(1) 检查（比较 execs 和阈值），绝大多数时候立即返回
- Flag 变化后，`WeightedScheduler` 的 alias table 会在下一次 corpus addition 时自然重建
- `AtomicBool::load(Relaxed)` 在热路径上的开销与之前 `OnceLock::get()` 相同（约 1 条指令）

### 替换 OnceLock 为 AtomicBool

之前各 flag 使用 `OnceLock<bool>` 在首次访问时从环境变量初始化，之后不可变。现在改为全局 `AtomicBool`：

- 启动时 `dynconf_init_from_env()` 从环境变量读取初始值并写入 AtomicBool
- DynConf 启用后可以在运行时通过 `DynConfFlag::set()` 动态修改
- 热路径访问函数（`should_ignore_*`）标记为 `#[inline(always)]`

## 使用方法

```bash
# 正常运行（不启用 DynConf，行为与之前完全一致）
./fuzzer -i seeds -o corpus

# 启用 DynConf
LIBAFL_DYNCONF=1 ./fuzzer -i seeds -o corpus

# 启用 DynConf + 自定义 cycle 大小
LIBAFL_DYNCONF=1 LIBAFL_DYNCONF_CYCLE=100000 ./fuzzer -i seeds -o corpus

# 原有环境变量仍然有效（设置 flag 初始值）
LIBAFL_IGNORE_HITCOUNT_NOVELTY=1 LIBAFL_DYNCONF=1 ./fuzzer -i seeds -o corpus
```

启用 DynConf 后，stderr 会输出状态转换日志：
```
[DynConf] Enabled with cycle=500000 (exploit=450000, explore=50000)
[DynConf] Initial config: hitcount=false, len=false, time=false, coverage=false
[DynConf] EXPLOIT->EXPLORE: baseline_rate=2.00e-4, flipping IGNORE_LEN_PENALTY from false to true (execs=450000)
[DynConf] ADOPT: IGNORE_LEN_PENALTY = true (explore_rate=3.50e-4 > baseline=2.00e-4, execs=500000)
[DynConf] EXPLOIT->EXPLORE: baseline_rate=3.20e-4, flipping IGNORE_TIME_PENALTY from false to true (execs=950000)
[DynConf] REVERT: IGNORE_TIME_PENALTY back to false (explore_rate=1.80e-4 <= baseline=3.20e-4, execs=1000000)
```

## 向后兼容

不设置 `LIBAFL_DYNCONF` 时：
- AtomicBool 从环境变量初始化一次（与之前 OnceLock 行为相同）
- `DynConfStage::perform()` 检查 `enabled == false` 后立即返回
- 行为与修改前完全一致

## 修改的文件

### 新增文件

- **`crates/libafl/src/dynconf.rs`**：核心模块，包含以下组件：
  - 4 个全局 `AtomicBool` flag（`DYNCONF_IGNORE_HITCOUNT_NOVELTY` 等）
  - 内联访问函数（`should_ignore_hitcount_novelty()` 等）
  - `DynConfFlag` 枚举：4 个 flag 的类型安全表示，提供 `get()`/`set()`/`from_index()`/`name()`
  - `DynConfMetadata`：存储在 fuzzer state 中的元数据（phase、config、统计信息、cycle 配置）
  - `DynConfStage`：实现 `Stage + Restartable`，每次 `fuzz_one()` 做 O(1) 窗口检查
  - `dynconf_init_from_env()`：启动时从环境变量初始化 AtomicBool（含 `fuzzerlog_conf` 日志）
  - `dynconf_maybe_enable()`：初始化 metadata，检查 `LIBAFL_DYNCONF=1`

### 修改的文件

- **`crates/libafl/src/lib.rs`**：添加 `#[cfg(feature = "std")] pub mod dynconf;`
- **`crates/libafl/src/feedbacks/map.rs`**：移除 `OnceLock` 静态变量和 `should_ignore_hitcount_novelty()` 函数定义，替换为 `use crate::dynconf::should_ignore_hitcount_novelty;`
- **`crates/libafl/src/schedulers/testcase_score.rs`**：
  - `LenTimeMulTestcasePenalty::compute()`：移除 `IGNORE_LEN` / `IGNORE_TIME` OnceLock，替换为 `dynconf::should_ignore_len_penalty()` / `should_ignore_time_penalty()`
  - `CorpusWeightTestcaseScore::compute()`：移除 `IGNORE_TIME_WEIGHT` / `IGNORE_COVERAGE` OnceLock，替换为 `dynconf::should_ignore_time_penalty()` / `should_ignore_coverage_weight()`
  - 移除不再需要的 `fuzzerlog_conf` import（已移至 `dynconf_init_from_env()`）
- **`fuzzers/inprocess/fuzzbench/src/lib.rs`**：
  - 添加 import：`DynConfStage`, `dynconf_init_from_env`, `dynconf_maybe_enable`
  - 在 `fuzzerlog_start()` 后调用 `dynconf_init_from_env()`
  - 在 state 创建后调用 `dynconf_maybe_enable(&mut state)`
  - 在两个分支（MOpt / HavocScheduled）的 stage tuple 中添加 `DynConfStage::new()`
