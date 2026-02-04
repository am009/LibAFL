# 基于环境变量的Mutator调度策略禁用

我们只关注fuzzbench 这个fuzzer：（`fuzzers/inprocess/fuzzbench/src/lib.rs`）

1. 必须在代码逻辑被禁用的时候，打印出信息提示。并且使用static的bool变量保证这个只打印一次，防止淹没输出。
2. 同样使用static bool变量的方式降低getenv的开销，不用每次都查环境变量。

# 分析fuzzbench的mutator调度逻辑

## 1. 整体架构

fuzzbench (`fuzzers/inprocess/fuzzbench/src/lib.rs`) 使用以下组件进行变异调度：

```
Stages 顺序: calibration → tracing → i2s → power
                                           ↓
                                    StdMOptMutator (MOpt调度)
                                           ↓
                              havoc_mutations + tokens_mutations
```

**关键代码位置**:
- `lib.rs:334-339`: StdMOptMutator 创建
- `lib.rs:329-331`: I2S 变异阶段
- `lib.rs:383`: Stages 组合

---

## 2. MOpt 变异调度器 (核心)

**文件**: `crates/libafl/src/mutators/mopt_mutator.rs`

MOpt 是基于 **粒子群优化 (PSO)** 的自适应变异调度算法，来源于 AFL++。

### 2.1 两种模式

| 模式 | 说明 | 周期 |
|------|------|------|
| **Pilot Fuzzing** | 使用多个 swarm 探索不同的 mutator 概率分布，计算每个 swarm 的 fitness | 50000 次执行 |
| **Core Fuzzing** | 使用 pilot 阶段找到的最优 swarm 的概率分布 | 500000 次执行 |

### 2.2 调度参数

```rust
// lib.rs:334-339
let mutator = StdMOptMutator::new(
    &mut state,
    havoc_mutations().merge(tokens_mutations()),
    7,   // max_stack_pow: 最大堆叠变异次数的幂
    5,   // swarm_num: swarm 数量
)?;
```

### 2.3 变异选择逻辑 (`select_algorithm`, mopt_mutator.rs:316-348)

```rust
pub fn select_algorithm(&mut self) -> Result<MutationId, Error> {
    // 生成随机数 select_prob
    let select_prob: f64 =
        self.probability_now[self.swarm_now][operator_num - 1] * self.rand.next_float();

    // 基于累积概率分布选择变异算子
    for i in 0..operator_num {
        if select_prob < self.probability_now[self.swarm_now][i] {
            res = i;
            break;
        }
    }
    Ok(res.into())
}
```

### 2.4 迭代次数 (`iterations`, mopt_mutator.rs:615-617)

```rust
fn iterations(&self, state: &mut S, _: &I) -> u64 {
    1 << (1 + state.rand_mut().below_or_zero(self.max_stack_pow))
}
```
每次变异执行 **2^(1+random(0..7))** 次堆叠变异，即 **2~256 次**。

### 2.5 PSO 更新逻辑 (`pso_update`, mopt_mutator.rs:251-312)

1. 根据每个 mutator 的发现率 (finds/cycles) 更新全局最优 `g_best`
2. 更新速度 `v_now` 和位置 `x_now`:
   ```
   v_now = w_now * v_now + rand * (l_best - x_now) + rand * (g_best - x_now)
   x_now = x_now + v_now
   ```
3. 归一化后重新计算累积概率分布 `probability_now`

### 2.6 Pilot/Core 模式切换 (`post_exec`, mopt_mutator.rs:388-497)

- **Pilot 模式**: 每个 swarm 运行 `period_pilot`(50000) 次后切换到下一个 swarm
- 所有 swarm 完成后，选择 fitness 最高的 swarm，进入 **Core 模式**
- Core 模式运行 `period_core`(500000) 次后，调用 `pso_update()` 并返回 Pilot 模式

---

## 3. Havoc Mutations (基础变异列表)

**文件**: `crates/libafl/src/mutators/havoc_mutations.rs`

共 **27 个基础变异算子**：

| 类别 | 变异算子 | 数量 |
|------|----------|------|
| Bit/Byte 翻转 | `BitFlipMutator`, `ByteFlipMutator` | 2 |
| Byte 算术 | `ByteIncMutator`, `ByteDecMutator`, `ByteNegMutator`, `ByteRandMutator`, `ByteAddMutator` | 5 |
| 多字节算术 | `WordAddMutator`, `DwordAddMutator`, `QwordAddMutator` | 3 |
| 有趣值替换 | `ByteInterestingMutator`, `WordInterestingMutator`, `DwordInterestingMutator` | 3 |
| 字节删除 | `BytesDeleteMutator` × 4 (权重更高) | 4 |
| 字节扩展/插入 | `BytesExpandMutator`, `BytesInsertMutator`, `BytesRandInsertMutator` | 3 |
| 字节设置/复制 | `BytesSetMutator`, `BytesRandSetMutator`, `BytesCopyMutator`, `BytesInsertCopyMutator` | 4 |
| 字节交换 | `BytesSwapMutator` | 1 |
| Crossover | `CrossoverInsertMutator`, `CrossoverReplaceMutator` | 2 |

加上 `tokens_mutations()` 后，总共约 **29+ 个变异算子**。

---

## 4. I2S (Input-to-State) 变异

**位置**: lib.rs:329-331

```rust
let i2s = StdMutationalStage::new(HavocScheduledMutator::new(tuple_list!(
    I2SRandReplace::new()
)));
```

基于 CmpLog 反馈的变异，利用比较指令中的数据指导变异。通过 `ShadowTracingStage` 收集比较信息。

---

## 5. 总结

fuzzbench 的 mutator 调度核心是 **MOpt (PSO优化)**：

1. **自适应学习**: 通过 PSO 算法学习每个变异算子的效果
2. **双阶段探索**: pilot/core 两阶段探索最优概率分布
3. **堆叠变异**: 每轮执行 2~256 次变异
4. **多策略结合**: havoc + token + I2S 反馈

---

## 6. 可调度的环境变量

| 环境变量 | 作用 | 状态 |
|----------|------|------|
| `LIBAFL_DISABLE_MOPT` | 禁用 MOpt PSO 调度，使用均匀随机选择 | 已实现 |

---

## 7. LIBAFL_DISABLE_MOPT 实现方案

### 7.1 设计思路

在 `fuzzers/inprocess/fuzzbench/src/lib.rs` 中：

1. **检查环境变量**: 使用 `std::env::var("LIBAFL_DISABLE_MOPT")` 检查是否设置
2. **替换 Mutator**:
   - 默认: 使用 `StdMOptMutator` (PSO 优化调度)
   - 禁用时: 使用 `HavocScheduledMutator` (均匀随机调度)
3. **打印提示**: 禁用时打印一次提示信息

### 7.2 对比

| 特性 | StdMOptMutator | HavocScheduledMutator |
|------|----------------|----------------------|
| 调度算法 | PSO 自适应概率分布 | 均匀随机选择 |
| 迭代次数 | 2^(1+random(0..7)) | 2^(1+random(0..7)) |
| 学习能力 | 有 (pilot/core 模式) | 无 |
| 状态依赖 | 需要 MOpt metadata | 无状态 |

### 7.3 实现方式

由于 Rust 类型系统要求编译时确定类型，使用条件分支将 stages 构建和 fuzz_loop 调用分开处理：

```rust
let disable_mopt = std::env::var("LIBAFL_DISABLE_MOPT").is_ok();

if disable_mopt {
    println!("[LIBAFL] MOpt disabled, using HavocScheduledMutator (uniform random)");
    let mutator = HavocScheduledMutator::with_max_stack_pow(
        havoc_mutations().merge(tokens_mutations()),
        7,
    );
    let power = StdPowerMutationalStage::new(mutator);
    let mut stages = tuple_list!(calibration, tracing, i2s, power);
    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
} else {
    let mutator = StdMOptMutator::new(...)?;
    let power = StdPowerMutationalStage::new(mutator);
    let mut stages = tuple_list!(calibration, tracing, i2s, power);
    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;
}
```

