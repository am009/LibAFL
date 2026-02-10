# 基于环境变量的mutator按类别禁用

当前的目标是,设置环境变量开关一类mutator。比如设置了某个特殊环境变量后，将会关闭这一类mutator的使用。

2. 必须在代码逻辑被禁用的时候，打印出信息提示。并且使用类似C语言中static的bool变量保证这个只打印一次，防止淹没输出。
3. 同样使用static bool变量的方式降低getenv的开销，不用每次都查环境变量。

mutator已经用fuzzerlog_add_mutator_name进行了插桩,搜索它可以找到所有的mutator

我们关注的fuzzer是fuzzers/inprocess/fuzzbench.

### Mutator的分类

下面是来自其他fuzzer的mutator名字映射到分类. 

```
mutator_unify_map = {
    # --- Bitflip ---
    "rnd_bitflip": "bitflip",
    "byte_flip": "bitflip",
    "bitflip_1": "bitflip",
    "bitflip_2": "bitflip",
    "bitflip_4": "bitflip",
    "bitflip_8": "bitflip",
    "bitflip_16": "bitflip",
    "bitflip_32": "bitflip",
    "havoc_bitflip": "bitflip",
    "havoc_flip8": "bitflip",
    "mopt_bitflip_1": "bitflip",
    "mopt_bitflip_2": "bitflip",
    "mopt_bitflip_4": "bitflip",
    "mopt_bitflip_8": "bitflip",
    "mopt_bitflip_16": "bitflip",
    "mopt_bitflip_32": "bitflip",
    "mopt_havoc_bitflip1": "bitflip",
    "mopt_havoc_bitflip2": "bitflip",
    "mopt_havoc_bitflip4": "bitflip",
    "mopt_havoc_bitflip8": "bitflip",
    "mopt_havoc_bitflip16": "bitflip",
    "mopt_havoc_bitflip32": "bitflip",
    "bitflip": "bitflip",

    # --- Arithmetic ---
    "byte_inc": "arith",
    "byte_dec": "arith",
    "arith_8_add": "arith",
    "arith_8_minus": "arith",
    "arith_16_le_add": "arith",
    "arith_16_le_minus": "arith",
    "arith_16_be_add": "arith",
    "arith_16_be_minus": "arith",
    "arith_32_le_add": "arith",
    "arith_32_le_minus": "arith",
    "arith_32_be_add": "arith",
    "arith_32_be_minus": "arith",
    "havoc_arith_sub_8": "arith",
    "havoc_arith_add_8": "arith",
    "havoc_arith_sub_16_le": "arith",
    "havoc_arith_sub_16_be": "arith",
    "havoc_arith_add_16_le": "arith",
    "havoc_arith_add_16_be": "arith",
    "havoc_arith_sub_32_le": "arith",
    "havoc_arith_sub_32_be": "arith",
    "havoc_arith_add_32_le": "arith",
    "havoc_arith_add_32_be": "arith",
    "havoc_byteadd": "arith",
    "havoc_bytesub": "arith",
    "mopt_arith_8_add": "arith",
    "mopt_arith_8_minus": "arith",
    "mopt_arith_16_le_add": "arith",
    "mopt_arith_16_le_minus": "arith",
    "mopt_arith_16_be_add": "arith",
    "mopt_arith_16_be_minus": "arith",
    "mopt_arith_32_le_add": "arith",
    "mopt_arith_32_le_minus": "arith",
    "mopt_arith_32_be_add": "arith",
    "mopt_arith_32_be_minus": "arith",
    "mopt_havoc_arith8": "arith",
    "mopt_havoc_arith_sub_16_le": "arith",
    "mopt_havoc_arith_sub_16_be": "arith",
    "mopt_havoc_arith_add_16_le": "arith",
    "mopt_havoc_arith_add_16_be": "arith",
    "mopt_havoc_arith_sub_32_le": "arith",
    "mopt_havoc_arith_sub_32_be": "arith",
    "mopt_havoc_arith_add_32_le": "arith",
    "mopt_havoc_arith_add_32_be": "arith",
    "add_sub_2": "arith",
    "add_sub_8": "arith",
    "add_sub_4": "arith",
    "add_sub_1": "arith",

    # --- Interesting / Magic values ---
    "magic_values": "interesting",
    "interesting_8": "interesting",
    "interesting_16_le": "interesting",
    "interesting_16_be": "interesting",
    "interesting_32_le": "interesting",
    "interesting_32_be": "interesting",
    "havoc_interesting_8": "interesting",
    "havoc_interesting_16_le": "interesting",
    "havoc_interesting_16_be": "interesting",
    "havoc_interesting_32_le": "interesting",
    "havoc_interesting_32_be": "interesting",
    "mopt_interesting_8": "interesting",
    "mopt_interesting_16_le": "interesting",
    "mopt_interesting_16_be": "interesting",
    "mopt_interesting_32_le": "interesting",
    "mopt_interesting_32_be": "interesting",
    "mopt_havoc_interesting_8": "interesting",
    "mopt_havoc_interesting_16_le": "interesting",
    "mopt_havoc_interesting_16_be": "interesting",
    "mopt_havoc_interesting_32_le": "interesting",
    "mopt_havoc_interesting_32_be": "interesting",

    # --- Dictionary / Extra ---
    "static_dict": "dict_extra",
    "extra_rep": "dict_extra",
    "extra_ins": "dict_extra",
    "havoc_extra_rep": "dict_extra",
    "havoc_extra_ins": "dict_extra",
    "mopt_extra_rep": "dict_extra",
    "mopt_extra_ins": "dict_extra",
    "mopt_havoc_extra_rep": "dict_extra",
    "mopt_havoc_extra_ins": "dict_extra",

    "mopt_havoc_auto_extra_rep": "cmplog_auto_dict",
    "mopt_havoc_auto_extra_ins": "cmplog_auto_dict",
    "havoc_auto_extra_rep": "cmplog_auto_dict",
    "havoc_auto_extra_ins": "cmplog_auto_dict",
    "auto_extra_overwrite": "cmplog_auto_dict",
    "auto_extra_insert": "cmplog_auto_dict",
    "mopt_auto_extra_rep": "cmplog_auto_dict",
    "mopt_auto_extra_insert": "cmplog_auto_dict",

    # --- Random bytes ---
    "rnd_byte": "random_bytes",
    "rnd_bytes": "random_bytes",
    "pure_rnd_bytes": "random_bytes",
    "rnd_memset": "random_bytes",
    "rnd_memclr": "random_bytes",
    "havoc_rnd_8": "random_bytes",
    "mopt_havoc_rnd_8": "random_bytes",

    # --- Structural byte-level mutations ---
    "rnd_memswap": "structural_bytes",
    "rnd_memcopy": "structural_bytes",
    "byte_repeat": "structural_bytes",
    "expand": "structural_bytes",
    "shrink": "structural_bytes",
    "havoc_clone": "structural_bytes",
    "havoc_ins": "structural_bytes",
    "havoc_rep": "structural_bytes",
    "havoc_rep_fixed": "structural_bytes",
    "havoc_switch": "structural_bytes",
    "havoc_del": "structural_bytes",
    "havoc_shuffle": "structural_bytes",
    "havoc_delone": "structural_bytes",
    "havoc_insertone": "structural_bytes",
    "mopt_havoc_clone": "structural_bytes",
    "mopt_havoc_rep": "structural_bytes",
    "mopt_havoc_rep_fixed": "structural_bytes",
    "mopt_havoc_del": "structural_bytes",

    # --- ASCII numbers ---
    "ascii_num": "ascii_num",
    "ascii_num_change": "ascii_num",
    "havoc_asciinum": "ascii_num",
    "havoc_insertasciinum": "ascii_num",

    # --- Splice ---
    "splice": "splice",
    "havoc_splice_overwrite": "splice",
    "havoc_splice_insert": "splice",
    "mopt_splice": "splice",
    "mopt_havoc_splice_overwrite": "splice",
    "mopt_havoc_splice_insert": "splice",
}
```

cmplog相关逻辑单独作为一类

### LibAFL Mutator分类

下面是LibAFL的mutator名字映射到分类:

```
libafl_mutator_unify_map = {
    # --- Bitflip ---
    "BitFlip": "bitflip",
    "ByteFlip": "bitflip",

    # --- Arithmetic ---
    "ByteInc": "arith",
    "ByteDec": "arith",
    "ByteNeg": "arith",
    "ByteAddMutator": "arith",
    "WordAddMutator": "arith",
    "DwordAddMutator": "arith",
    "QwordAddMutator": "arith",
    "Negate": "arith",
    "Inc": "arith",
    "Dec": "arith",
    "TwosComplement": "arith",
    "EncodedInc": "arith",
    "EncodedDec": "arith",
    "EncodedAdd": "arith",

    # --- Interesting / Magic values ---
    "ByteInterestingMutator": "interesting",
    "WordInterestingMutator": "interesting",
    "DwordInterestingMutator": "interesting",

    # --- Dictionary / Extra ---
    "TokenInsert": "dict_extra",
    "TokenReplace": "dict_extra",

    # --- CmpLog / Auto Dict ---
    "I2SRandReplace": "cmplog_auto_dict",
    "I2SRandReplaceBinonly": "cmplog_auto_dict",
    "AFLppRedQueen": "cmplog_auto_dict",

    # --- Random bytes ---
    "ByteRand": "random_bytes",
    "BytesRandSet": "random_bytes",
    "Rand": "random_bytes",
    "EncodedRand": "random_bytes",

    # --- Structural byte-level mutations ---
    "BytesDelete": "structural_bytes",
    "BytesExpand": "structural_bytes",
    "BytesInsert": "structural_bytes",
    "BytesRandInsert": "structural_bytes",
    "BytesSet": "structural_bytes",
    "BytesCopy": "structural_bytes",
    "BytesInsertCopy": "structural_bytes",
    "BytesSwapMutator1": "structural_bytes",
    "BytesSwapMutator2": "structural_bytes",
    "EncodedDelete": "structural_bytes",
    "EncodedInsertCopy": "structural_bytes",
    "EncodedCopy": "structural_bytes",

    # --- Splice ---
    "CrossoverInsert": "splice",
    "CrossoverReplace": "splice",
    "MappedCrossoverInsert": "splice",
    "MappedCrossoverReplace": "splice",
    "Splice": "splice",
    "Crossover": "splice",
    "MappedCrossover": "splice",
    "EncodedCrossoverInsert": "splice",
    "EncodedCrossoverReplace": "splice",

    # 以此为分界线,下面的mutator不需要使用环境变量开关

    # --- Grammar-based (Grimoire) ---
    "GrimoireExtensionMutator1": "grammar_grimoire",
    "GrimoireExtensionMutator2": "grammar_grimoire",
    "GrimoireExtensionMutator3": "grammar_grimoire",
    "GrimoireRecursiveReplacement": "grammar_grimoire",
    "GrimoireStringReplacement": "grammar_grimoire",
    "GrimoireRandomDelete": "grammar_grimoire",

    # --- Grammar-based (Nautilus) ---
    "NautilusRandom": "grammar_nautilus",
    "NautilusRecursion": "grammar_nautilus",
    "NautilusSplice": "grammar_nautilus",

    # --- Grammar-based (Gramatron) ---
    "GramatronRandom": "grammar_gramatron",
    "GramatronSplice": "grammar_gramatron",
    "GramatronRecursion": "grammar_gramatron",

    # --- Unicode ---
    "UnicodeCategoryRand": "unicode",
    "UnicodeSubcategoryRand": "unicode",
    "UnicodeCategoryTokenReplace": "unicode",
    "UnicodeSubcategoryTokenReplace": "unicode",

    # --- Scheduler/Meta Mutators ---
    "StdMOpt": "scheduler_meta",
    "TuneableScheduled": "scheduler_meta",
    "SingleChoiceScheduled": "scheduler_meta",
    "HavocScheduled": "scheduler_meta",
    "LoggerScheduled": "scheduler_meta",

    # --- Other ---
    "Lua": "other",
}
