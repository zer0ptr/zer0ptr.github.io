---
title: "Learn Fuzzing in 30 days - Day 1"
description: ""
pubDatetime: 2027-01-01 19:50:03
tags: ["Fuzzing","Translation"]
categories: ["Fuzzing"]
---

> ## Previous 
> In the new year I decided to start learning fuzzing. In this process, I will use @u1f838's series of fuzzing learning articles (https://github.com/u1f383/fuzzing-learning-in-30-days) as the main source of knowledge, and here I will provide my English-translated version of it.

## [Day 1] Overview of Fuzz Testing Concepts

> This series is about fuzzing, covering topics like its concepts, implementation, and evolution. It's aimed at people with some programming background. After reading, you'll at least understand how fuzzing works, and if you fully digest it, you may already have most of the knowledge about fuzzing.

Fuzzing is a **software testing** technique. Its core idea is to **automatically generate random inputs** for a program and watch for abnormal behavior, like crashes or assertion failures, to find potential program bugs.

Here is a simple example, the file **test.c** is the source code you want to test. It reads 8 bytes from stdin and prints them out, but before printing, it checks whether the first two bytes of the input (`input`) (1) are `AB`. If they are, it will execute the bug code (2) and trigger a segmentation fault that ends the program. Here, (1) corresponds to some real execution conditions in the actual program, and (2) corresponds to the problematic bad code.

test.c：

```c
// gcc -o test test.c
#include <unistd.h>

int main()
{
    char input[8] = {0};
    read(STDIN_FILENO, input, 8);
    if (input[0] == 'A' && input[1] == 'B') // (1)
        *((unsigned int *)0) = 0xdeadbeef; // (2)
    write(STDOUT_FILENO, input, 8);
    return 0;
}
```

But in reality, large programs usually have millions of lines, and even medium or small ones have at least tens of thousands of lines. Looking for issues line by line is just too slow. Automating this kind of testing is the way to go, which is why fuzzing came about. Fuzzing automatically does three things: 1. runs the target program, 2. feeds it input, and 3. reports the execution results. The program that handles all this is called a fuzzer, and depending on development or execution efficiency, different programming languages might be chosen to implement it.

For test.c, we implemented a fuzzer **fuzzer.py** in Python to automatically fuzz **test**, trying to feed each element of `inps` and using the exit status (1) to check if **test** runs into any abnormal behavior. In the end, we found that the element `'AB'` triggers the abnormal behavior.

fuzzer.py：

```python
import subprocess

target = './test'
inps = ['AA', 'BB', 'BA', 'AB']

for inp in inps:
    try:
        subprocess.run([target], input=inp.encode(), capture_output=True, check=True)
    except subprocess.CalledProcessError: # (1)
        print(f"bug found with input: '{inp}'")

# (output)
# bug found with input: 'AB'
```

Before the invention of fuzz testing, in order to check **whether a program's functionality was working properly**, people would write some test scripts or **Unit Tests**. This is a bit different from fuzz testing. The former is about finding program abnormalities, while the latter simply tests whether the functions provided by the program run correctly.

This also relates to why fuzz testing is categorized under Security. Under normal circumstances, users use services in the 'intended way,' so once the Unit Test passes, it means the service works correctly and meets user needs. However, not all users will use it as expected. If the program doesn’t check for these unexpected usages, some vulnerabilities may exist in the program. Minor ones could just cause the service to stop, while major ones could allow attackers to gain control of the host. Fuzz testing fits perfectly with the attacker’s perspective: running the program with randomly generated inputs and checking the results to see if any input triggers a vulnerability.

In short, fuzz testing is used to find program vulnerabilities so developers can fix them quickly and prevent attackers from exploiting them.

