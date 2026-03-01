# autotokens-pass.cc 实现解析

源文件：`crates/libafl_cc/src/autotokens-pass.cc`

## 概述

AutoTokensPass 是一个 LLVM Module Pass，在编译期静态提取目标程序中的**常量字符串和整数常量**，构建一个"字典"（dictionary）。这些 token 会在 fuzzing 时被用于变异策略，帮助 fuzzer 生成包含有意义 magic bytes / magic strings 的输入。

## 整体架构

```
源码 → LLVM IR → AutoTokensPass 扫描 → 提取 tokens → 输出
                                                        ├─ 方式1: 写入文件 (AFL_LLVM_DICT2FILE)
                                                        └─ 方式2: 嵌入 ELF section "libafl_token"
```

## Pass 注册

```cpp
PB.registerOptimizerLastEPCallback(...)  // 在优化流水线最后执行
```

通过 `llvmGetPassPluginInfo()` 注册为 LLVM plugin，在 **Optimizer 的最后阶段** 执行。这意味着它看到的 IR 已经经过了所有优化。

对应 Rust 侧，在 `crates/libafl_cc/src/clang.rs` 中定义了 `LLVMPasses::AutoTokens`，编译后作为动态库 `autotokens-pass.so` 加载。

## 输出方式

两种输出模式，由环境变量 `AFL_LLVM_DICT2FILE` 控制：

1. **文件模式**：当 `AFL_LLVM_DICT2FILE` 设置为绝对路径时，通过 `dict2file()` 将 token 追加写入该文件（AFL 兼容格式，如 `"\x00\x01hello"`）。
2. **Section 嵌入模式**（默认/LibAFL 模式）：将所有 token 打包存入 ELF 的 `libafl_token` section（macOS 上为 `__DATA,__libafl_token`）。运行时通过 `__token_start` / `__token_stop` 符号访问。

## Token 提取逻辑

Pass 遍历模块中每个函数的每个基本块的每条指令，提取两大类 token：

### 1. 整数常量提取（CmpInst 分支）

当遇到 **比较指令**（`CmpInst`，包括 `icmp` 和 `fcmp`）时：

- 取比较的第二个操作数（operand 1），检查是否为 `ConstantInt`
- 跳过 >= 64 位上限的值
- 仅提取 **4 字节**（`val > 0x10000 && val < 0xffffffff`）和 **8 字节**（`val > 0x100000001`）范围的整数
- 根据比较谓词（predicate），额外生成一个 **边界值** `val2 = val ± 1`：
  - `UGT / ULE / OGT / OLE / SLE / SGT`：`val2 = val + 1`（无符号/正数情况）
  - `ULT / UGE / OLT / OGE / SLT / SGE`：`val2 = val - 1`
  - 对有符号比较且值为负数的情况做特殊处理
  - `EQ / NE` 等其他谓词：不生成额外值

**目的**：在 fuzzing 时帮助越过整数边界检查，如 `if (x > 0x1234)` → 提取 `0x1234` 和 `0x1235`。

### 2. 字符串常量提取（CallInst 分支）

当遇到 **函数调用指令** 时，识别以下目标函数：

| 函数 | 参数数量 | 特点 |
|------|---------|------|
| `strcmp` | 2 | 字符串比较 |
| `memcmp` / `bcmp` | 3 | 内存比较，第3个参数为长度 |
| `strncmp` | 3 | 带长度的字符串比较 |
| `strcasecmp` | 2 | 不区分大小写比较 |
| `strncasecmp` | 3 | 带长度的不区分大小写比较 |
| `llvm.memcpy.p0i8.p0i8.i64` | 3 | LLVM 内部 memcpy（用于局部变量初始化） |
| `std::basic_string::compare/find` | >=2 | C++ std::string 的比较/查找 |

对每个匹配的调用，pass 会验证函数签名是否正确，然后尝试从两个参数中提取常量字符串。

#### 字符串来源的三种情况

1. **字面量字符串**：直接通过 `getConstantStringInfo()` 获取，如 `strcmp(x, "hello")`
2. **全局变量**：解析 `ConstantExpr` 的 `GetElementPtr` → `GlobalVariable` → `ConstantDataArray`，如 `static char g[] = "foo"; strcmp(x, g)`
3. **局部变量**：通过 `llvm.memcpy.p0i8.p0i8.i64` 调用跟踪。当检测到 memcpy 初始化局部变量时，在 `valueMap` 中记录 `指针 → 字符串内容` 的映射。后续比较函数使用该指针时，从 map 中恢复字符串。如 `char local[] = "foo"; strcmp(x, local)`

#### 字符串处理规则

- 只处理**恰好一个参数为常量**的情况（`HasStr1 ^ HasStr2`），因为两边都是常量的比较对 fuzzing 无意义
- 跳过长度 < 2 的字符串
- 对于 `memcmp/strncmp/strncasecmp`，用第3个参数（长度）截断字符串
- 对非 memcmp 的字符串比较函数，追加 `\0` 终止符
- 最终取较长的字符串（即使比较长度较短），因为这对 fuzzing 更有帮助
- 上限 `MAX_AUTO_EXTRA = 32` 字节
- 最终跳过长度 < 3 的 token

## Section 嵌入格式

当使用 section 嵌入模式时，所有 token 先去重排序，然后打包为如下二进制格式：

```
[len1: 1 byte][token1: len1 bytes][len2: 1 byte][token2: len2 bytes]...
```

- 每个 token 前有 1 字节长度前缀（因此单个 token 最大 255 字节，实际受 `MAX_AUTO_EXTRA=32` 限制）
- 总大小上限 `0xfffff0` 字节
- token 数量上限 `MAX_AUTO_EXTRAS = 32768`
- 存入全局变量 `libafl_dictionary_<module_name>`，放在 `libafl_token` section

## 运行时读取

在 `crates/libafl_targets/src/coverage.c` 中：
```c
extern uint8_t __start_libafl_token;  // section 起始
extern uint8_t __stop_libafl_token;   // section 结束
uint8_t *__token_start = &__start_libafl_token;
uint8_t *__token_stop = &__stop_libafl_token;
```

在 `crates/libafl_targets/src/coverage.rs` 中通过 `autotokens()` 函数解析 section 内容，返回 `Tokens` 对象供 fuzzer 使用。

## 关键常量

| 常量 | 值 | 含义 |
|------|---|------|
| `MAX_AUTO_EXTRA` | 32 | 单个 token 最大长度 |
| `USE_AUTO_EXTRAS` | 4096 | 基础 token 数量 |
| `MAX_AUTO_EXTRAS` | 32768 | 最大 token 数量 |

## 局限性

1. **无位置感知**：提取的 token 是全局的，不与具体的代码位置/coverage edge 关联。所有 token 在 fuzzing 全程都会被使用，即使对应的代码路径尚未到达。
2. **局部变量跟踪有限**：依赖 `llvm.memcpy` 的模式匹配，对 <= 4 字节的局部变量可能失效（源码注释）。
3. **优化器影响**：编译器优化可能改变字符串的表示方式，导致遗漏或提取错误的值。
4. **仅静态提取**：只能提取编译时可见的常量，无法处理运行时动态生成的比较值（这是 dyn dict / cmplog 要解决的问题）。

## 对 scheduled dict 改进的启示

当前 pass 的主要局限在于 token 和 coverage edge 没有关联。scheduled dict 的改进方案需要：
1. 在 LTO coverage 插桩的同时，记录每条 edge 对应的目标基本块
2. 对目标基本块内的所有指令运行类似 autotokens 的提取逻辑
3. 建立 `bitmap_index → [tokens]` 的映射
4. 运行时仅在发现新 edge 时，才将对应的 token 加入字典
