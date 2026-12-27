---
title: glibc_malloc_chunk
description: ""
lang: zh
pubDatetime: 2026-02-06
tag: ["堆", "Heap"]
categories: ["Heap"]
---

# glibc_malloc_chunk

### Overview
在程序的执行过程中，我们称由 malloc 申请的内存为 chunk 。这块内存在 ptmalloc 内部用 malloc_chunk 结构体来表示。当程序申请的 chunk 被 free 后，会被加入到相应的空闲管理列表中。无论chunk的大小、状态如何，他们都是使用同一数据结构——malloc_chunk，只不过是表现形式有所不同。  

malloc_chunk结构如下：
```c
/*
  This struct declaration is misleading (but accurate and necessary).
  It declares a "view" into memory allowing access to necessary
  fields at known offsets from a given base. See explanation below.
*/
struct malloc_chunk {

  INTERNAL_SIZE_T      prev_size;  /* Size of previous chunk (if free).  */
  INTERNAL_SIZE_T      size;       /* Size in bytes, including overhead. */

  struct malloc_chunk* fd;         /* double links -- used only if free. */
  struct malloc_chunk* bk;

  /* Only used for large blocks: pointer to next larger size.  */
  struct malloc_chunk* fd_nextsize; /* double links -- used only if free. */
  struct malloc_chunk* bk_nextsize;
};
```
根据不同的chunk类型，malloc_chunk会有部分内容选择性“表示”。

堆段中存在的 chunk 类型如下：

- Allocated chunk;
- Free chunk;
- Top chunk;
- Last Remainder chunk.

### allocated chunk
allocated chunk，也就是分配给用户的 chunk，其图示如下：

![images](./images/heap_glibc_malloc_chunk/allocated_chunk.png)

图中左方三个箭头依次表示：

- chunk：该Allocated chunk的起始地址；
- mem：该Allocated chunk中用户可用区域的起始地址
- next_chunk：下一个 chunck（无论类型）的起始地址。

图中结构体内部各字段的含义依次为：
> - prev_size：若上一个 chunk 可用，则此字段赋值为上一个 chunk 的大小；否则，此字段被用来存储上一个 chunk 的用户数据；
> - size：此字段赋值本 chunk 的大小，其最后三位包含标志信息：
>    - PREV_INUSE § – 置「1」表示上个 chunk 被分配；
>    - IS_MMAPPED (M) – 置「1」表示这个 chunk 是通过 mmap 申请的（较大的内存）；
>    - NON_MAIN_ARENA (N) – 置「1」表示这个 chunk 属于一个 thread arena。  
>
> malloc_chunk 中的其余结构成员，如 fd、 bk，没有使用的必要而拿来存储用户数据；
> 用户请求的大小被转换为内部实际大小，因为需要额外空间存储 malloc_chunk，此外还需要考虑对齐。

### free chunk
free chunk就是用户free后释放的chunk。
![free_chunk.png](./images/heap_glibc_malloc_chunk/free_chunk.png)

图中结构体内部各字段的含义依次为：

- prev_size: 两个相邻 free chunk 会被合并成一个，因此该字段总是保存前一个 allocated chunk 的用户数据；
- size: 该字段保存本 free chunk 的大小；
- fd: Forward pointer —— 本字段指向同一 bin 中的下个 free chunk（free chunk 链表的前驱指针）；
- bk: Backward pointer —— 本字段指向同一 bin 中的上个 free chunk（free chunk 链表的后继指针）。

# References
- [Understanding glibc malloc](https://sploitfun.wordpress.com/2015/02/10/understanding-glibc-malloc/comment-page-1/)
- [syscall used by malloc](https://sploitfun.wordpress.com/2015/02/11/syscalls-used-by-malloc/)
- [CTF Wiki-堆相关数据结构](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/heap-structure/#bin)
- [Linux进程分配内存的两种方式--brk() 和mmap()](https://www.cnblogs.com/vinozly/p/5489138.html)
- CSDN
    - [理解 glibc malloc：主流用户态内存分配器实现原理](https://blog.csdn.net/maokelong95/article/details/51989081)
    - [堆基础-glibc_malloc_threading](https://blog.csdn.net/qq_43390703/article/details/121366849?spm=1001.2014.3001.5501)
    - [堆基础-glibc_malloc_system_call](https://blog.csdn.net/qq_43390703/article/details/121366820?spm=1001.2014.3001.5501)
    - [堆基础-glibc_malloc_bin](https://blog.csdn.net/qq_43390703/article/details/121366718)
    - [堆基础-glibc_malloc_chunk](https://blog.csdn.net/qq_43390703/article/details/121366777)
