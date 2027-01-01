---
title: "Learn Fuzzing in 30 days - Day 2"
description: ""
lang: zh
pubDatetime: 2027-01-01 00:00:00
tags: ["Fuzzing","Translation"]
categories: ["Fuzzing"]
---

# [Day 2] Fuzzing 内部架构



简单介绍一下 **basic block**。程序在执行时，会根据不同的条件执行不同的代码，而这些条件主要通过 `if` 来定义。以下面的代码为例，当 `a == 1 && b == 2` 条件满足时，会输出 `"condition 1"`，除此之外都会输出 `"condition 2"`。

```c
if (a == 1 && b == 2)
	puts("condition 1");
else
    puts("condition 2");
```



如果将执行逻辑画成图，就会像下图这样。而通常这种表示程序执行流程的图就称为 **control flow graph** (CFG)。每个方格都代表一个 basic block。被划分在同一个 basic block 中的代码一定会**从第一条 instruction 开始执行**，不会有其他代码通过 branch instruction 到达 basic block 中第一条之外的 instruction，并且保证同一个 basic block 内的 instruction 一定都会被执行到。

![](./images/learn_fuzzing_in_30_days/2-0.png)



下图是使用工具 (IDA) 生成的 instruction level CFG，对照上述 basic block 的说明即可理解：

![](./images/learn_fuzzing_in_30_days/2-1.png)



---



回到正题，整个 fuzzing 流程大致可以拆分为三个 components，分别是：1. seed selection、2. mutation、3. coverage。



![](./images/learn_fuzzing_in_30_days/2-2.png)

> 在 Day1 的基础上，**fuzzer.py** 与 **test.c** 分别做了一些更新。

**corpus** 是过去曾经产生新 coverage 的所有 input，或者是初始化时给定的 seed。以 **fuzzer.py** 为例，`inps = ['A', 'B']` 就是所有 seed，可以将其视为 corpus。

不同的 seed 具有**不同的属性**，例如 seed 的执行速度或产生的 coverage。而通过分析这些属性来挑选 seed 的算法，就称为 **seed selection**。**fuzzer.py** 的 selection 算法比较简单，使用最早加入的 seed 作为下一个 input (1)。

之后，挑选出来的 seed 会进行 **mutate**，以增加随机性。**fuzzer.py** 的 mutation 算法会给挑选出来的 seed 加上一个随机字符 (2)，作为最终的 **input**。

将 input 喂入 target program 后，**fuzzer.py** 使用输出结果作为判断执行效果的依据。**test.c** 在输入满足特定条件时会分别输出 `"AAA"` 与 `"BBB"`，这也代表当程序有输出时，执行流程会更接近 bug，因此将其加入 corpus（变量 `inps[]`）当中 (3)。在这里，可以将**输出结果的多少**视为 **coverage**。如果有输出，就代表该 input 是 **interesting**。

虽然 coverage 的形式可以自行定义，但在大多数情况下，执行越多代码就代表越有可能执行到漏洞。因此，coverage 通常指的是**执行了多少代码**。而代码本身又由 basic block 组成，所以需要通过某些方式，在 basic block 执行前插入一段用于记录的代码，这项技术称为**插桩 (instrumentation)**。

如果 mutate 效果不好，input 就可能无法获得新的 coverage。为了避免这种情况，有时 fuzzer 会让 corpus 发生很大的变化 (4)，或者定期打乱 corpus，这样可能会有意想不到的效果。



test.c:

```c
// gcc -o test test.c
#include <unistd.h>
#include <stdio.h>

int main()
{
    char input[8] = {0};
    read(STDIN_FILENO, input, 8);

    if (input[0] == 'A') {
        puts("AAA");
        if (input[1] == 'B') {
            puts("BBB");
            if (input[2] == 'C') {
                *((unsigned int *)0) = 0xdeadbeef; // bug
            }
        }
    }
    return 0;
}
```



fuzzer.py:

```python
import subprocess
import random

target = './test'
inps = ['A', 'B']
count = 1

while True:
    inp = inps[0] # (1)
    inp += random.choice(['A', 'B', 'C']) # (2)
    del inps[0]
    count += 1

    try:
        comp = subprocess.run([target], input=inp.encode(), capture_output=True, check=True)
        if comp.stdout != b'':
            inps.append(inp) # (3)
    except subprocess.CalledProcessError:
        print(f"bug found with input: '{inp}'")
        break

    if count % 100 == 0 or len(inps) == 0: # (4)
        inps = ['A', 'B']
```



因此，一个 fuzzer 的好坏通常取决于这几点：1. **seed selection** 能否挑出真正有意义的 seed、2. **mutate** 的随机操作是否高效、3. 获取 **coverage** 的方式是否会带来大量的 overhead。

