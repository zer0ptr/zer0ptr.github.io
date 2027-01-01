---
title: "Learn Fuzzing in 30 days - Day 2"
description: ""
pubDatetime: 2027-01-01 00:00:00
tags: ["Fuzzing","Translation"]
categories: ["Fuzzing"]
---

## [Day 2] Fuzzing internal structure

Here is a brief introduction to **basic block**. When running a program, it executes different code depending on the conditions, and the main condition is defined by 'if'. For example, in the code below, when the condition 'a == 1 & b == 2' is met, ''condition 1' is printed; all other conditions print ''condition 2'. 

```c
if (a == 1 && b == 2)
puts("condition 1"); 
else
puts("condition 2"); 
```

If we draw the execution logic as a diagram, it would look like the one below. Usually, this kind of diagram representing the program's execution flow is called a **control flow graph** (CFG). Each square represents a basic block. The code divided into the same basic block will **always start executing from the first instruction**. No other code can reach any instruction in the basic block except the first one through a branch instruction, and all instructions within the same basic block are guaranteed to be executed.

![](./images/learn_fuzzing_in_30_days/2-0.png)

The following image shows the instruction-level CFG generated using the tool (IDA), and you can understand it by referring to the description of the basic blocks above.

![](./images/learn_fuzzing_in_30_days/2-1.png)

---

Getting back on our topic, the whole fuzzing process can basically be broken down into three components: 1. seed selection, 2. mutation, and 3. coverage.

![](./images/learn_fuzzing_in_30_days/2-0.png)

> Based on the Day1 version, **fuzzer.py** and **test.c** have both had some updates. 

**Corpus** refers to all inputs that have previously generated new coverage, or the seeds given at initialization. In the case of **fuzzer.py**, `inps = ['A', 'B']` represents all the seeds, which can be considered the corpus.

Different seeds have **different properties**, such as execution speed or coverage generated, and the algorithm that picks seeds based on analyzing these properties is called **seed selection**. The selection algorithm in **fuzzer.py** is pretty simple: it uses the oldest seed as the next input (1).

After that, the chosen seed undergoes **mutation** to add randomness. The mutation algorithm in **fuzzer.py** adds a random character to the chosen seed (2) to create the final **input**.


After feeding the input into the target program, **fuzzer.py** uses the output to determine whether the execution was good or bad. **test.c** will output "AAA" and "BBB" when the input meets certain conditions. This also means that when the program produces output, the execution path is closer to a bug, so these inputs are added to the corpus (variable `inps[]`) (3). Here, the amount of output can be seen as **coverage**, and if there’s any output, the input is considered **interesting**.

Although you can define coverage however you like, in most cases, executing more code means a higher chance of reaching a bug. Therefore, coverage usually refers to **how much code gets executed**, and code itself is made up of basic blocks. So, you need to insert some code to record execution before each basic block runs—this technique is called **instrumentation**.

To avoid situations where mutation doesn’t achieve new coverage, fuzzers sometimes make the corpus change drastically (4) or periodically shuffle it, which can lead to unexpected results.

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

So the quality of a fuzzer is usually judged by: 1. whether the **seed selection** can pick truly meaningful seeds, 2. whether the randomness in **mutation** is efficient, and 3. whether the way **coverage** is obtained causes a lot of overhead.


