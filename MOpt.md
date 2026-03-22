# MOpt 原理详解

## 什么是 MOpt？

MOpt (Mutator Optimization) 是一种智能的变异算子调度器，最初在 AFL++ 中实现。它的核心思想是：**不是随机选择变异算子，而是通过机器学习算法动态调整每个变异算子的选择概率，让表现好的算子被更频繁地使用**。

简单来说：
- 传统 Fuzzer：随机选择变异算子（每个算子机会均等）
- MOpt Fuzzer：根据算子的历史表现，动态调整选择概率（好用的算子更容易被选中）

## 核心算法：粒子群优化 (PSO)

MOpt 使用了一种叫做 **粒子群优化 (Particle Swarm Optimization, PSO)** 的算法来寻找最优的变异算子概率分布。

### PSO 的直观理解

想象一群鸟在寻找食物：
1. 每只鸟都有自己的飞行方向和速度
2. 每只鸟会记住自己找到食物最多的位置（局部最优）
3. 整个鸟群会共享全局最优位置（全局最优）
4. 每只鸟会综合考虑：
   - 保持当前的飞行惯性
   - 向自己的历史最佳位置靠近
   - 向全局最佳位置靠近

在 MOpt 中：
- **鸟群** = 多个 swarm（默认 5 个）
- **每只鸟的位置** = 一组变异算子的概率分布
- **食物** = 发现新的有趣测试用例（crashes 或新路径）
- **飞行** = 调整概率分布

## MOpt 的两种工作模式

### 1. Pilot Fuzzing（试点模糊测试）

**目的**：探索不同的概率分布，找出哪种分布效果最好

**工作流程**：
```
Swarm 0 运行 50,000 次 → 计算效率 → 记录最佳
    ↓
Swarm 1 运行 50,000 次 → 计算效率 → 记录最佳
    ↓
Swarm 2 运行 50,000 次 → 计算效率 → 记录最佳
    ↓
Swarm 3 运行 50,000 次 → 计算效率 → 记录最佳
    ↓
Swarm 4 运行 50,000 次 → 计算效率 → 记录最佳
    ↓
选出效率最高的 Swarm
```

**效率计算公式**：
```
fitness = 新发现的数量 / (执行次数 / 5000)
```

这个公式的意思是：在相同的执行次数下，发现越多新东西，效率越高。

### 2. Core Fuzzing（核心模糊测试）

**目的**：使用 Pilot 阶段找到的最佳概率分布进行深度测试

**工作流程**：
```
使用最佳 Swarm 的概率分布
    ↓
运行 500,000 次
    ↓
更新 PSO 参数
    ↓
回到 Pilot Fuzzing 模式
```

## PSO 算法详解

### 关键参数

```rust
w_init: 0.9    // 初始惯性权重（保持原有方向的倾向）
w_end: 0.3     // 最终惯性权重
g_max: 5000.0  // 最大迭代次数
V_MAX: 1.0     // 速度上限
V_MIN: 0.05    // 速度下限
```

### 核心变量（以 5 个 swarm、10 个算子为例）

1. **x_now[5][10]**：当前位置
   - 每个 swarm 的每个算子的当前概率权重
   - 例如：`x_now[0][3] = 0.15` 表示 swarm 0 中算子 3 的权重是 0.15

2. **v_now[5][10]**：当前速度
   - 每个 swarm 的每个算子的概率变化速度
   - 速度越大，概率调整越激进

3. **l_best[5][10]**：局部最优
   - 每个 swarm 历史上表现最好时的概率分布
   - 每个 swarm 独立记录

4. **g_best[10]**：全局最优
   - 所有 swarm 中表现最好的概率分布
   - 全局共享

5. **probability_now[5][10]**：累积概率
   - 用于实际选择算子的累积概率分布
   - 例如：`[0.1, 0.25, 0.5, 0.7, 1.0]` 表示：
     - 算子 0：10% 概率
     - 算子 1：15% 概率
     - 算子 2：25% 概率
     - 算子 3：20% 概率
     - 算子 4：30% 概率

### 初始化过程 (pso_initialize)

```rust
// 1. 为每个 swarm 的每个算子随机初始化权重
for swarm in 0..5 {
    for i in 0..10 {
        x_now[swarm][i] = random(0.1, 0.8)  // 随机权重
        v_now[swarm][i] = 0.1                // 初始速度
        l_best[swarm][i] = 0.5               // 局部最优初始值
        g_best[i] = 0.5                      // 全局最优初始值
    }

    // 2. 归一化：确保所有权重加起来等于 1
    sum = sum(x_now[swarm])
    for i in 0..10 {
        x_now[swarm][i] /= sum
    }

    // 3. 计算累积概率分布
    probability_now[swarm][0] = x_now[swarm][0]
    for i in 1..10 {
        probability_now[swarm][i] = probability_now[swarm][i-1] + x_now[swarm][i]
    }
}
```

### 更新过程 (pso_update)

**在 Core Fuzzing 结束后调用，更新所有 swarm 的参数**

```rust
// 1. 更新惯性权重（随着迭代次数增加而减小）
g_now += 1
w_now = (w_init - w_end) * (g_max - g_now) / g_max + w_end
// 开始时 w_now ≈ 0.9（更依赖惯性）
// 结束时 w_now ≈ 0.3（更依赖最优位置）

// 2. 更新全局最优 g_best
for i in 0..10 {
    // 统计所有 swarm 中算子 i 的总发现数
    total_finds[i] = core_finds[i] + sum(pilot_finds[all_swarms][i])

    // 计算算子 i 的全局最优概率
    g_best[i] = total_finds[i] / sum(total_finds)
}

// 3. 更新每个 swarm 的位置和速度
for swarm in 0..5 {
    for i in 0..10 {
        // PSO 核心公式
        v_now[swarm][i] = w_now * v_now[swarm][i]                    // 惯性项
                        + rand() * (l_best[swarm][i] - x_now[swarm][i])  // 局部最优项
                        + rand() * (g_best[i] - x_now[swarm][i])         // 全局最优项

        // 更新位置
        x_now[swarm][i] += v_now[swarm][i]

        // 限制在合理范围内
        x_now[swarm][i] = clamp(x_now[swarm][i], V_MIN, V_MAX)
    }

    // 归一化并计算累积概率
    normalize(x_now[swarm])
    compute_cumulative_probability(probability_now[swarm], x_now[swarm])
}
```

### 算子选择过程 (select_algorithm)

**每次变异时调用，根据当前概率分布选择一个算子**

```rust
// 1. 生成一个 [0, 1) 的随机数
select_prob = random(0.0, 1.0)

// 2. 在累积概率分布中查找对应的算子
// 例如：probability_now = [0.1, 0.25, 0.5, 0.7, 1.0]
//      select_prob = 0.3
//      → 0.3 > 0.25 且 0.3 < 0.5
//      → 选择算子 2

for i in 0..10 {
    if select_prob < probability_now[swarm_now][i] {
        return i  // 返回算子索引
    }
}
```

## 完整的工作流程示例

假设有 5 个 swarm，10 个变异算子：

### 第一轮：Pilot Fuzzing

```
1. Swarm 0 开始工作
   - 使用 probability_now[0] 选择算子
   - 运行 50,000 次
   - 记录每个算子的发现数和使用次数
   - 计算 fitness[0] = 新发现数 / (50000 / 5000)
   - 如果某个算子效率高，更新 l_best[0]

2. Swarm 1 开始工作
   - 使用 probability_now[1] 选择算子
   - 运行 50,000 次
   - 计算 fitness[1]
   - 更新 l_best[1]

3. Swarm 2, 3, 4 依次工作...

4. 所有 swarm 完成后
   - 比较 fitness[0..4]
   - 选出最高的，假设是 Swarm 2
   - 进入 Core Fuzzing 模式
```

### 第二轮：Core Fuzzing

```
1. 使用 Swarm 2 的概率分布
   - 运行 500,000 次
   - 持续记录每个算子的表现

2. 500,000 次后
   - 调用 pso_update()
   - 更新所有 swarm 的 x_now, v_now
   - 更新 g_best（全局最优）
   - 回到 Pilot Fuzzing 模式
```

### 第三轮：Pilot Fuzzing（改进版）

```
1. 所有 swarm 的概率分布已经被 PSO 更新
   - 它们会向全局最优 g_best 靠近
   - 同时保持一定的多样性（不同 swarm 仍有差异）

2. 重复 Pilot → Core → Pilot 循环
   - 概率分布不断优化
   - 好用的算子概率越来越高
   - 不好用的算子概率越来越低
```

## 关键统计数据

### Pilot Mode 统计

- **pilot_operator_finds[swarm][op]**：每个 swarm 中每个算子的发现数
- **pilot_operator_cycles[swarm][op]**：每个 swarm 中每个算子的使用次数
- **swarm_fitness[swarm]**：每个 swarm 的整体效率

### Core Mode 统计

- **core_operator_finds[op]**：Core 模式下每个算子的发现数
- **core_operator_cycles[op]**：Core 模式下每个算子的使用次数

### 效率计算

```rust
// Pilot 模式：每个 swarm 的整体效率
fitness = new_finds / (pilot_time / 5000.0)

// PSO 更新：每个算子的效率
efficiency[op] = (finds_v2[op] - finds[op]) / (cycles_v2[op] - cycles[op])

// 如果效率提高，更新局部最优
if efficiency > eff_best[swarm][op] {
    eff_best[swarm][op] = efficiency
    l_best[swarm][op] = x_now[swarm][op]
}
```

## 为什么 MOpt 有效？

1. **自适应**：根据实际表现动态调整，不需要人工调参
2. **多样性**：多个 swarm 并行探索，避免陷入局部最优
3. **平衡**：Pilot 模式探索，Core 模式利用，两者交替进行
4. **渐进**：惯性权重逐渐减小，从探索转向收敛

## 与传统 Havoc 的对比

### 传统 Havoc（均匀随机）

```
每个算子被选中的概率 = 1 / 算子总数
例如：10 个算子，每个 10% 概率
```

### MOpt（自适应）

```
初始：每个算子概率随机
运行：根据表现动态调整
结果：好用的算子可能达到 20-30%，不好用的降到 2-3%
```

## 实际效果

根据原始论文（USENIX Security 2019）：
- MOpt 在多个基准测试中比传统 AFL 提升 10-30%
- 发现更多 unique crashes
- 更快达到代码覆盖率饱和

## 总结

MOpt 的核心思想可以用一句话概括：

**让数据说话，让表现好的变异算子获得更多机会，通过 PSO 算法自动找到最优的概率分布。**

这就像一个自动调参的系统，不断学习哪些变异策略对当前目标程序最有效，然后把资源集中在这些策略上，从而提高整体的 fuzzing 效率。
