---
title: "glibc malloc: Chunk Layout"
description: ""
pubDatetime: 2026-02-06
tags: ["Heap", "glibc"]
categories: ["Heap"]
---

# Chunk layout in glibc malloc

### Overview
A **chunk** is a block of memory that `malloc` allocates. Inside ptmalloc, a `malloc_chunk` structure describes the block. When the program calls `free`, the allocator places the chunk on the appropriate free list. Chunks of every size and state share this structure, though the meaning of its fields varies.

Here is the definition of `malloc_chunk`.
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
Which fields are meaningful depends on the type of chunk.

The heap contains four types of chunks.

- Allocated chunks
- Free chunks
- The top chunk
- The last remainder chunk

### Allocated chunks
The diagram shows a chunk that the allocator has handed to the caller.

![images](./images/heap_glibc_malloc_chunk/allocated_chunk.png)

The three arrows on the left mark the following addresses.

- `chunk` points to the beginning of the allocated chunk.
- `mem` points to the first byte the caller can use.
- `next_chunk` points to the start of the next chunk, whatever its type.

Reading down the diagram, the fields have the following meanings.
> - `prev_size` holds the size of the preceding chunk if that chunk is free. Otherwise, this word can hold user data from the preceding chunk.
> - `size` records the size of this chunk. Its three low bits encode flags.
>    - `PREV_INUSE` (P) is set when the preceding chunk is in use.
>    - `IS_MMAPPED` (M) is set when `mmap` supplied the chunk, typically for a large allocation.
>    - `NON_MAIN_ARENA` (N) is set when the chunk belongs to a thread arena.
>
> An allocated chunk can use the space occupied by fields such as `fd` and `bk` for user data.
> The allocator converts the requested size to an internal size that accounts for metadata and alignment.

### Free chunks
A free chunk is a block the caller has released with `free`.
![free_chunk.png](./images/heap_glibc_malloc_chunk/free_chunk.png)

The diagram shows how the allocator uses the fields in a free chunk.

- `prev_size` holds the preceding allocated chunk’s user data in this layout because the allocator coalesces adjacent free chunks.
- `size` records the size of the free chunk.
- `fd` is the forward link to the next free chunk in the same bin.
- `bk` is the backward link to the preceding free chunk in the same bin.


# References
- [Understanding glibc malloc](https://sploitfun.wordpress.com/2015/02/10/understanding-glibc-malloc/comment-page-1/)
- [syscall used by malloc](https://sploitfun.wordpress.com/2015/02/11/syscalls-used-by-malloc/)
- [CTF Wiki – Heap Data Structures](https://ctf-wiki.org/pwn/linux/user-mode/heap/ptmalloc2/heap-structure/#bin)
- [Two Ways Linux Processes Allocate Memory Using brk() and mmap()](https://www.cnblogs.com/vinozly/p/5489138.html)
- CSDN
    - [Understanding glibc malloc and How User-Space Allocators Work](https://blog.csdn.net/maokelong95/article/details/51989081)
    - [Heap Basics – glibc_malloc_threading](https://blog.csdn.net/qq_43390703/article/details/121366849?spm=1001.2014.3001.5501)
    - [Heap Basics – glibc_malloc_system_call](https://blog.csdn.net/qq_43390703/article/details/121366820?spm=1001.2014.3001.5501)
    - [Heap Basics – glibc_malloc_bin](https://blog.csdn.net/qq_43390703/article/details/121366718)
    - [Heap Basics – glibc_malloc_chunk](https://blog.csdn.net/qq_43390703/article/details/121366777)
