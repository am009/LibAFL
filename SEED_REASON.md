# LibAFL的种子保留原因基于环境变量的逻辑禁用

通常对于Fuzzer，除了crash，有两个重要的种子保留原因，一个是发现了新的边，另外一个是边的运行次数发生了变化。

主要关注fuzzbench 模糊测试器（`fuzzers/inprocess/fuzzbench/src/lib.rs`）。需要在设置了相关环境变量之后，不考虑边的次数，仅在发现新的边的时候，才认为种子是interesting的，保留到队列中。

2. 必须在代码逻辑被禁用的时候，打印出信息提示。并且使用static的bool变量保证这个只打印一次，防止淹没输出。
3. 同样使用static bool变量的方式降低getenv的开销，不用每次都查环境变量。

## LibAFL的种子保留原因逻辑分析

### 整体流程

fuzzbench fuzzer 的种子保留判定经过以下链路：

```
目标程序执行 → 原始边覆盖计数
  → HitcountsMapObserver 桶化（classify_counts）
  → MaxMapFeedback::is_interesting 比较历史最大值
  → 判定是否 interesting → 保留或丢弃
```

### 1. Observer 层：HitcountsMapObserver 的命中次数桶化

**文件**: `crates/libafl/src/observers/map/hitcount_map.rs`

fuzzbench fuzzer 在 `lib.rs:279` 创建 observer：

```rust
let edges_observer =
    HitcountsMapObserver::new(unsafe { std_edges_map_observer("edges") }).track_indices();
```

`HitcountsMapObserver` 在 `post_exec()` 中调用 `classify_counts()`，使用 `COUNT_CLASS_LOOKUP` 查找表将原始边命中次数映射为 AFL 风格的桶值：

| 原始命中次数 | 桶化后的值 |
|-------------|-----------|
| 0           | 0（未覆盖）|
| 1           | 1         |
| 2           | 2         |
| 3           | 4         |
| 4-7         | 8         |
| 8-15        | 16        |
| 16-31       | 32        |
| 32-127      | 64        |
| 128-255     | 128       |

**关键点**：这意味着边的命中次数即使发生变化，只要没有跨越桶的边界，观测到的值不会改变。但一旦跨越桶边界（例如从命中 1 次变为 2 次，或从 3 次变为 4 次），观测值就会不同。

### 2. Feedback 层：MaxMapFeedback 的 interesting 判定

**文件**: `crates/libafl/src/feedbacks/map.rs`

fuzzbench fuzzer 在 `lib.rs:286` 创建 feedback：

```rust
let map_feedback = MaxMapFeedback::new(&edges_observer);
```

`MaxMapFeedback` 实际类型为 `MapFeedback<C, DifferentIsNovel, O, MaxReducer>`，其 `is_interesting` 逻辑（`map.rs` 约 532-586 行）：

```
对每一条已覆盖的边 i（当前值 != 0）:
    existing = history_map[i]          // 该边历史最大桶化值
    reduced  = MaxReducer::reduce(existing, current_value)
             = max(existing, current_value)
    if DifferentIsNovel::is_novel(existing, reduced):
        // 即 existing != max(existing, current_value)
        // 即 current_value > existing
        → 标记为 interesting
```

**种子被保留（interesting）的两种情况**：

1. **发现新边**：某条边之前从未被覆盖（`history_map[i] == 0`），现在被覆盖了（`current_value > 0`）。此时 `max(0, current_value) != 0`，判定为 novel。

2. **边的命中次数桶发生上升**：某条边之前的最大桶化值为 X，现在的桶化值为 Y > X。例如之前最大命中 1 次（桶值 1），现在命中了 2 次（桶值 2），由于 `max(1, 2) = 2 != 1`，判定为 novel。

### 3. 其他组件的作用

- **`feedback_or!` 宏**（`lib.rs:292-296`）：由于只有 `map_feedback` 一个元素，宏直接返回该 feedback 本身，没有 OR 组合逻辑。
- **`CrashFeedback`**（`lib.rs:299`）：作为 objective 而非 feedback，仅用于判定输入是否导致崩溃并保存到 crashes 目录，不影响正常种子保留。
- **`track_indices()`**：仅用于记录哪些边索引是 novel 的，供 `IndexesLenTimeMinimizerScheduler` 调度器做语料库最小化使用，不影响 interesting 判定本身。

### 4. 总结：当前种子保留的两个原因

| 保留原因 | 触发条件 | 对应逻辑 |
|---------|---------|---------|
| 发现新边 | `history_map[i] == 0` 且 `current_value > 0` | `max(0, v) != 0` |
| 边命中次数桶上升 | `current_value > history_map[i]`（桶化后的值） | `max(old, new) != old` |

**要实现"仅在发现新边时保留种子"的目标**，需要在设置环境变量后，将 `DifferentIsNovel`（只要值不同就算 novel）替换为一种只在 `existing == 0 && reduced > 0` 时才算 novel 的判定逻辑，或者跳过 `HitcountsMapObserver` 的桶化直接使用二值化的覆盖图（只区分"覆盖"与"未覆盖"）。
