# 改进fuzzbench

针对 fuzzers/inprocess/fuzzbench，现在需要进一步改进它，提升fuzzer性能。

需要做以下两件事：
- 检查当前fuzzer是否是基于LTO模式编译，在LTO最后阶段插桩的。不是的话，尝试启用LTO。参考cmplog模式的插桩
- dyn dict功能，
- coverage aware dict功能。

## dyn dict

- AFLplusplus-dyndict.patch 这个patch是一个AFL++支持 dyn dict时的diff。总的来说，核心在于get_prog_addr_attr和addr_static_cb函数。在cmplog相关逻辑的时候，额外获取比较两边的指针，是否指向只读区域的信息。如果指向只读区域，则很可能是指向了某个被比较的常量字符串。然后将这个常量字符串加入一个单独的字典即可。然后是增加一个使用这个字典的mutator，让它交由MOpt去调度。

## coverage aware dict

- crates/libafl_cc/src/autotokens-pass.cc （详细实现解析见 [autotokens-pass.md](autotokens-pass.md)）

当前auto tokens功能会提取程序中的常量字符串。但是如果提取了大量这样的字符串，效率不高。为了提升dict的质量，让fuzzing的coverage更好：

改进方案：基于LTO的coverage插桩模式（仅支持LTO模式）。
- 在插桩的时候，会在某条边被执行的时候，增加bitmap某个位置的计数器。我们希望和bitmap联动。在做coverage插桩的同时，去用auto tokens相关逻辑提取计数器对应的跳转边的，跳转目标基本块上用到的所有常量字符串。从而将每个常量字符串和某个bitmap中的下标联系起来，形成一个map映射。
- 在fuzzing的时候，每当发现了新的coverage，都根据之前生成的map映射，提取出新的常量字符串，加入单独的dict字典中。然后增加一个使用这个字典的mutator，让它交由MOpt去调度。
