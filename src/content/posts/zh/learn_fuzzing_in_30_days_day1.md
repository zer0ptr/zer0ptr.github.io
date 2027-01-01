---
title: "Learn Fuzzing in 30 days - Day 1"
description: ""
lang: zh
pubDatetime: 2027-01-01 19:50:03
tags: ["Fuzzing","Translation"]
categories: ["Fuzzing"]
---

> ## 前情提要 
> 本系列文章是用于记录我的fuzzing学习，在这个过程中我将使用@u1f838的 Learn Fuzzing in 30 Days 系列文章 (https://github.com/u1f383/fuzzing-learning-in-30-days) 作为主要的知识来源，并在此提供我所翻译的简体中文（中国大陆）版本内容。


## [Day 1] 模糊测试概念总览

> 这个系列的主题是模糊测试，内容包括但不限于它的概念、实现和演进，面向有一定编程基础的读者。看完后，至少会知道模糊测试是怎么运作的。如果能完全消化，应该就已经掌握了模糊测试的大部分知识。



模糊测试又称作 fuzzing，是一种**软件测试**技术。其核心思路是**自动生成随机输入**，将其传给程序，再监控程序是否出现 crash、assertion failed 等异常，从而发现潜在的程序错误。

简单举个例子，文件 **test.c** 是你要测试的程序的源代码。程序从 stdin 读取 8 bytes 后打印出来，不过在打印之前，会先检查输入 (`input`) (1) 的前两个 bytes 是否为 `AB`。如果是，就会执行到写坏的代码 (2)，触发 segmentation fault，程序随之结束。这里的 (1) 对应实际程序中的某些执行条件，(2) 对应有问题的烂 code。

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



但实际上，大型程序往往有上百万行，中小型程序至少也有几千甚至几万行。一行一行找实在太慢了，把这种测试自动化才是可行的办法，模糊测试也就应运而生了。模糊测试就是自动完成这几件事：1. 执行目标程序、2. 喂入 input、3. 报告执行结果。负责做这些事的程序称为 fuzzer。考虑到开发效率或执行效率，大家会选择用不同的语言来实现。

对于 test.c，我们用 python 实现一个 fuzzer **fuzzer.py** 自动去对 **test** 进行模糊测试，尝试喂入 `inps` 的每个 element，并由 exit status (1) 判断 **test** 是否发生执行异常，最终会发现 element `'AB'` 会触发异常行为。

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



在模糊测试之前，为了检查**程序的功能**是否正常，我们会写一些测试脚本或 **Unit Test**。这与模糊测试的方向不太一样，前者是为了找出程序异常，后者只是测试程序提供的功能能否正常运行。

这也跟模糊测试被归入 Security 有关。一般情况下，用户会按**正常使用**的方式使用服务，因此 Unit Test 通过后，就代表服务能正常运行，满足用户的需求。然而，并非所有用户都会正常使用服务。如果程序没有检查这些预料之外的用法，留下了漏洞，轻则可能导致服务终止，重则可能让攻击者取得主机控制权。模糊测试的思路正好与攻击者的视角相符：执行程序，喂入随机生成的 input，再根据执行结果检查当前 input 是否让程序满足了触发漏洞的条件。

简而言之，模糊测试被拿来找程序漏洞，让程序员能尽快修补，避免被攻击者所利用。