# LibAFL fuzzbench fuzzer的基于环境变量的种子调度策略逻辑禁用

需要修改使它在检查到特定环境变量的时候，禁用相关的种子调度策略考量，包括是否倾向于更短的种子，是否倾向于coverage更多的种子，是否倾向于执行速度更快的种子三个方面。设置了环境变量后，就不再考虑对应的因素。

1. 必须在代码逻辑被禁用的时候，打印出信息提示。并且使用static的bool变量保证这个只打印一次，防止淹没输出。
2. 同样使用static bool变量的方式降低getenv的开销，不用每次都查环境变量。

# 调度策略分析：fuzzbench 模糊测试器

## 概述

fuzzbench 模糊测试器（`fuzzers/inprocess/fuzzbench/src/lib.rs`）实现了一种**复合调度策略**，它结合多种调度算法来优化模糊测试过程中的测试用例选择。

## 调度器架构

调度器配置位于 `lib.rs:346-353`：

```rust
let scheduler = IndexesLenTimeMinimizerScheduler::new(
    &edges_observer,
    StdWeightedScheduler::with_schedule(
        &mut state,
        &edges_observer,
        Some(PowerSchedule::fast()),
    ),
);
```

这创建了一个两层调度器层级结构：

1. **外层**：`IndexesLenTimeMinimizerScheduler`
2. **内层**：带有 `PowerSchedule::fast()` 的 `StdWeightedScheduler`

## 组件分析

### 1. IndexesLenTimeMinimizerScheduler

**用途**：基于多个因素进行语料库最小化和优先级排序。

**主要特性**：
- 跟踪每个测试用例覆盖的边/索引
- 优先选择以下测试用例：
  - **更短的输入长度**（偏好较小的输入）
  - **更快的执行速度**（更低的执行时间）
  - **独特的覆盖率**（覆盖其他输入未覆盖的边）

**优势**：
- 通过偏好最小化测试用例来减少语料库膨胀
- 通过优先选择执行更快的输入来提高模糊测试吞吐量
- 通过跟踪独特边来保持覆盖率多样性

```rust
pub type IndexesLenTimeMinimizerScheduler<CS, I, O> =
    MinimizerScheduler<CS, LenTimeMulTestcasePenalty, I, MapIndexesMetadata, O>;
```

`IndexesLenTimeMinimizerScheduler` 是一个类型别名，它将 `MinimizerScheduler` 配置为使用 `LenTimeMulTestcasePenalty` 作为惩罚函数，使用 `MapIndexesMetadata` 来跟踪覆盖率索引。其核心逻辑如下：

- **惩罚函数 `LenTimeMulTestcasePenalty`**（位于 `libafl/src/schedulers/testcase_score.rs:30-46`）：计算公式为 `执行时间(毫秒) × 输入长度`，惩罚值越低的种子越优先。这同时实现了对**更短种子**和**更快种子**的偏好。
- **覆盖率跟踪 `MapIndexesMetadata`**（位于 `libafl/src/feedbacks/map.rs:180-223`）：记录每个测试用例覆盖的边索引列表及引用计数 `tcref`。
- **最小化逻辑**：`MinimizerScheduler` 维护一个 `TopRatedsMetadata`，跟踪每个覆盖率索引的最优种子。在 `update_score()` 方法中，它会比较新种子的惩罚值与当前最优种子，如果更低则替换。被选中覆盖某些独特索引的种子会被标记为 `IsFavoredMetadata`。
- **选择逻辑**：在 `next()` 方法中，非 favored 种子有 95% 的概率被跳过，从而优先选择那些覆盖独特边且惩罚值低的种子。

### 2. StdWeightedScheduler

**用途**：为语料库条目分配权重以确定选择概率。

**主要特性**：
- 使用**能量调度算法**计算权重
- 与边观察器集成以跟踪覆盖率信息
- 根据选定的能量调度变体动态调整权重

**配置**：
- 使用模糊测试器状态和边观察器进行初始化
- 使用 `PowerSchedule::fast()` 作为调度算法

### 3. PowerSchedule::fast()

**用途**：实现 AFL 风格的能量调度，为测试用例分配能量/优先级。

**主要特征**：
- 属于能量调度家族（变体：`fast`、`explore`、`exploit`、`coe`、`lin`、`quad`）
- `fast` 变体针对**快速探索**输入空间进行了优化
- 为更可能快速发现新覆盖率的测试用例分配更高能量

**能量调度变体**（供参考）：
- `fast`：优先快速发现覆盖率
- `explore`：平衡的探索策略
- `exploit`：专注于利用有潜力的区域
- `coe`、`lin`、`quad`：不同的权重计算数学公式

## 调度器如何协同工作

复合调度器以层级方式运作：

1. **选择请求**：当模糊测试器需要测试用例时，它查询 `IndexesLenTimeMinimizerScheduler`

2. **最小化层**：外层调度器：
   - 过滤语料库以维护最小化测试用例
   - 考虑输入长度和执行时间
   - 委托内层调度器进行加权选择

3. **加权选择**：`StdWeightedScheduler`：
   - 应用能量调度计算来分配权重
   - 使用 `PowerSchedule::fast()` 计算能量值
   - 基于加权概率返回测试用例

4. **结果**：选中的测试用例返回给模糊测试器进行变异和执行

# 实现方案设计

## 环境变量定义

| 环境变量 | 作用 | 影响的代码位置 |
|---------|------|---------------|
| `LIBAFL_IGNORE_LEN_PENALTY` | 禁用对更短种子的偏好 | `LenTimeMulTestcasePenalty::compute()` |
| `LIBAFL_IGNORE_TIME_PENALTY` | 禁用对更快种子的偏好 | `LenTimeMulTestcasePenalty::compute()` 和 `CorpusWeightTestcaseScore::compute()` |
| `LIBAFL_IGNORE_COVERAGE_WEIGHT` | 禁用对覆盖率更高种子的偏好 | `CorpusWeightTestcaseScore::compute()` |

## 修改文件清单

### 1. `libafl/src/schedulers/testcase_score.rs`

#### 修改 `LenTimeMulTestcasePenalty::compute()`（第 30-46 行）

```rust
impl<I, S> TestcasePenalty<I, S> for LenTimeMulTestcasePenalty
where
    S: HasCorpus<I>,
    I: HasLen,
{
    fn compute(state: &S, entry: &mut Testcase<I>) -> Result<f64, Error> {
        // 使用 static 变量缓存环境变量检查结果，避免重复调用 getenv
        static IGNORE_LEN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        static IGNORE_TIME: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

        let ignore_len = *IGNORE_LEN.get_or_init(|| {
            let val = std::env::var("LIBAFL_IGNORE_LEN_PENALTY").is_ok();
            if val {
                eprintln!("[LibAFL] LIBAFL_IGNORE_LEN_PENALTY set: disabling length penalty in seed scheduling");
            }
            val
        });

        let ignore_time = *IGNORE_TIME.get_or_init(|| {
            let val = std::env::var("LIBAFL_IGNORE_TIME_PENALTY").is_ok();
            if val {
                eprintln!("[LibAFL] LIBAFL_IGNORE_TIME_PENALTY set: disabling time penalty in seed scheduling");
            }
            val
        });

        // 原始逻辑: execution_time_ms * input_length
        // 禁用后: 对应因子设为 1.0，不影响惩罚值
        let time_factor = if ignore_time {
            1.0
        } else {
            entry.exec_time().map_or(1, |d| d.as_millis()) as f64
        };

        let len_factor = if ignore_len {
            1.0
        } else {
            entry.load_len(state.corpus())? as f64
        };

        Ok(time_factor * len_factor)
    }
}
```

#### 修改 `CorpusWeightTestcaseScore::compute()`（约第 267-354 行）

需要在两处添加检查：

**a) 执行时间权重部分（约第 305-310 行）:**
```rust
// 原代码: weight *= 2.0 - (exec_us as f64 / avg_exec_us as f64);
// 当设置 LIBAFL_IGNORE_TIME_PENALTY 时，跳过此权重调整

static IGNORE_TIME_WEIGHT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
let ignore_time = *IGNORE_TIME_WEIGHT.get_or_init(|| {
    std::env::var("LIBAFL_IGNORE_TIME_PENALTY").is_ok()
    // 注意：打印信息已在 LenTimeMulTestcasePenalty 中处理，此处不重复打印
});

if !ignore_time {
    weight *= 2.0 - (exec_us as f64 / avg_exec_us as f64);
}
```

**b) 覆盖率权重部分（约第 321-335 行）:**
```rust
// 原代码: weight *= 1.0 + (tc_ref / avg_top_size);
// 当设置 LIBAFL_IGNORE_COVERAGE_WEIGHT 时，跳过此权重调整

static IGNORE_COVERAGE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
let ignore_coverage = *IGNORE_COVERAGE.get_or_init(|| {
    let val = std::env::var("LIBAFL_IGNORE_COVERAGE_WEIGHT").is_ok();
    if val {
        eprintln!("[LibAFL] LIBAFL_IGNORE_COVERAGE_WEIGHT set: disabling coverage weight in seed scheduling");
    }
    val
});

if !ignore_coverage {
    let tc_ref = match entry.metadata_map().get::<MapIndexesMetadata>() {
        Some(meta) => meta.refcnt() as f64,
        None => 0.0,
    };

    let avg_top_size = state.metadata::<TopRatedsMetadata>()?.map().len() as f64;
    weight *= 1.0 + (tc_ref / avg_top_size);
}
```

## 实现要点

1. **使用 `std::sync::OnceLock`**：这是 Rust 标准库提供的线程安全的惰性初始化原语，保证 `getenv` 只调用一次，且打印信息只输出一次。

2. **打印位置**：
   - `LIBAFL_IGNORE_LEN_PENALTY` 在 `LenTimeMulTestcasePenalty::compute()` 中打印
   - `LIBAFL_IGNORE_TIME_PENALTY` 在 `LenTimeMulTestcasePenalty::compute()` 中打印（因为这是第一个被调用的位置）
   - `LIBAFL_IGNORE_COVERAGE_WEIGHT` 在 `CorpusWeightTestcaseScore::compute()` 中打印

3. **默认值设计**：当环境变量设置后，对应的因子变为 `1.0`（乘法单位元），不影响最终计算结果，等效于禁用该因素的考量。

4. **影响范围**：
   - 禁用长度惩罚后：所有种子的长度被视为相同，调度器不再偏好更短的种子
   - 禁用时间惩罚后：所有种子的执行时间被视为相同，调度器不再偏好更快的种子
   - 禁用覆盖率权重后：所有种子的覆盖率引用计数被视为相同，调度器不再偏好覆盖更多独特边的种子

## 测试方法

```bash
# 禁用长度偏好
LIBAFL_IGNORE_LEN_PENALTY=1 cargo run --release

# 禁用时间偏好
LIBAFL_IGNORE_TIME_PENALTY=1 cargo run --release

# 禁用覆盖率偏好
LIBAFL_IGNORE_COVERAGE_WEIGHT=1 cargo run --release

# 全部禁用
LIBAFL_IGNORE_LEN_PENALTY=1 LIBAFL_IGNORE_TIME_PENALTY=1 LIBAFL_IGNORE_COVERAGE_WEIGHT=1 cargo run --release
```