---
title: "glibc malloc: Bins, Threads, Arenas, and System Calls"
description: ""
pubDatetime: 2026-02-06
tags: ["Heap", "glibc"]
categories: ["Heap"]
---

# Bins in glibc malloc

## Bins

### Overview

Freeing a chunk does not necessarily return it to the operating system right away. ptmalloc manages chunks on the heap and in memory-mapped regions. When the program requests memory again, the allocator looks for a suitable free chunk to reuse. This saves system calls and reduces overhead.
ptmalloc groups free chunks into **bins** by size and state. There are four broad categories, the fast bins, small bins, large bins, and unsorted bin. Within a category, separate lists can hold different size classes. Most use doubly linked lists, with fast bins as the exception.

The small, large, and unsorted bins share an array in `malloc_state`.
```c
#define NBINS 128
/* Normal bins packed as described above */
mchunkptr bins[ NBINS * 2 - 2 ];
```
> The `bins` array indexes the `fd` and `bk` links of each bin.

To simplify list operations, the allocator treats each bin header as a `malloc_chunk`. This avoids a separate header type and special cases. To save space and improve locality, it stores only the `fd` and `bk` pointers and adjusts the base address to access them as fields of a `malloc_chunk`.
Here are the first four entries on a 32-bit system.

| Array index | Overlapping fields |
| :--- | :--- |
| 0 | Bin 1 `fd` / Bin 2 `prev_size` |
| 1 | Bin 1 `bk` / Bin 2 `size` |
| 2 | Bin 2 `fd` / Bin 3 `prev_size` |
| 3 | Bin 2 `bk` / Bin 3 `size` |

The positions of `prev_size` and `size` in bin 2 coincide with those of `fd` and `bk` in bin 1. Only the links matter for list operations, so those words actually hold bin 1’s pointers. Each pair of neighboring headers shares space this way.

The bins appear in the following order.

1. The first is the unsorted bin. It holds a mixture of chunk sizes in no particular size order.
2. Bins 2 through 63 are small bins. Each holds one chunk size. Adjacent sizes differ by two machine words, or 8 bytes on a 32-bit system and 16 bytes on a 64-bit system.
3. Large bins follow the small bins. Each covers a range of sizes. Following `fd` takes you from larger to smaller chunks, with equal sizes ordered by recency of use.

> Fastbin chunks keep their in-use bit set, so ordinary consolidation skips them.

### Fast Bin
In this 32-bit example, fast chunks range from 16 to 80 bytes. Fast bins offer the quickest allocation and release path.

- **Number of bins** — 10
- Each bin is a singly linked list of free chunks of one size. Insertions and removals both happen at the head, giving last-in, first-out (LIFO) behavior.
- Chunk sizes increase in 8-byte steps.
- For example, `fast bin[0]` holds 16-byte chunks, `fast bin[1]` holds 24-byte chunks, and so on.
- All chunks in a given fast bin have the same size.
- During initialization, `malloc` sets the default upper limit to 64 bytes, so only sizes from 16 through 64 bytes qualify by default.
- Adjacent fast chunks stay separate. Deferring consolidation can increase fragmentation, but it makes `free` much faster.
- `malloc(fast chunk)`
    - Before the maximum size and the fast bins have been initialized, even a request in this range takes the small-bin path.
    - After initialization, the allocator computes the index and checks that bin.
    - If the bin contains a chunk, the allocator removes the first one and returns it.
- `free(fast chunk)`
    - Compute the index for this chunk size.
    - Push the released chunk onto the head of that bin.
![fast_chunk.png](./images/heap_glibc_malloc_bin/fast_chunk.png)

### Unsorted Bin
When small and large chunks are freed, they first enter the unsorted bin. This gives recently freed chunks a chance to satisfy new requests without the cost of finding their size class, speeding up allocation and release.
> **When do chunks move into small or large bins?** During allocation, if the fast and small bins cannot satisfy the request, the allocator can move chunks from the unsorted bin into their appropriate size classes as it processes them.

#### Count and size
- The unsorted bin contains a single doubly linked list of free chunks.
- Chunks of any size can enter it.
![](./images/heap_glibc_malloc_bin/unsorted_bin.png)

### Small Bin
In this example, chunks smaller than 512 bytes are small chunks. The bins that hold them are small bins.
#### Count and size
- There are 62 small bins.
    - Each is a circular doubly linked list. A chunk may need to be unlinked from the middle, which is why the links run both ways. New entries go at the head and normal allocations come from the tail.
- Sizes increase in 8-byte steps.
    - For instance, `small bin[0]` (bin 2) holds 16-byte chunks and `small bin[1]` (bin 3) holds 24-byte chunks. Since all chunks in a bin have the same size, no sorting is necessary.

#### Coalescing
Merging adjacent free chunks reduces fragmentation at the cost of a slower `free`.

#### malloc(small chunk)
- Initially the small bins are null, so even a small request takes the unsorted-bin path.
- The first call to `malloc` initializes the small and large bins in `malloc_state`. Each empty list points back to its own header.
- Subsequently, if the appropriate small bin contains a chunk, the allocator removes the last one and returns it.

#### free(small chunk)
On `free`, the allocator checks both physical neighbors. It unlinks free neighbors from their lists, merges them with the released chunk, and inserts the result at the head of the unsorted bin.


### Large Bin
#### Size ranges and counts
- The notes give a count of 62 large bins.
    - Each large bin uses a circular doubly linked list because chunks may be inserted or removed anywhere in the list.
- Sizes can vary within a bin. The largest chunk is at the head and the smallest at the tail.
    - The breakdown below lists 63 bins.
        - The first 32 use 64-byte intervals. For example, `large chunk[0]` (bin 65) covers 512–568 bytes and `large chunk[1]` (bin 66) covers 576–632 bytes.
        - The next 16 use 512-byte intervals.
        - The next 8 use 4,096-byte intervals.
        - The next 4 use 32,768-byte intervals.
        - The next 2 use 262,144-byte intervals.
        - One bin covers all remaining sizes.
#### Coalescing
The allocator merges adjacent free chunks.

#### malloc(large chunk)
- Initially the large bins are null, so a large request takes the path that looks for the next larger bin.
- The first call to `malloc` initializes the small and large bins in `malloc_state`. Each empty bin points to itself.
- If the largest chunk in the appropriate bin exceeds the requested size, the allocator walks from head to tail to find the closest fit. It then splits that chunk into two parts.
    - The caller receives a chunk of the requested size.
    - The remainder goes into the unsorted bin.
- If even the largest chunk is too small, the allocator scans the bin map for the smallest suitable nonempty bin. It selects and splits a chunk there if possible. Otherwise it falls back to the top chunk.


#### free(large chunk)
This works much like freeing a small chunk.


### Top Chunk
The top chunk sits at the upper end of an arena and belongs to no bin. It supplies memory when no bin can satisfy a request.

If the top chunk is large enough, the allocator splits it in two.
- The caller receives the requested chunk.
- The remainder becomes the new top chunk.

If the top chunk is too small, the allocator grows the heap with `sbrk` in the main arena or `mmap` in a thread arena.

The `prev_inuse` bit of the top chunk stays set. Otherwise, its predecessor would already have merged with it. **During initialization the unsorted-bin header can stand in for the top chunk.**

#### Last Remainder Chunk
The last remainder is the piece left over after splitting a chunk for a small request. Reusing it improves locality because successive small allocations can end up near each other.

Which chunk in an arena becomes the last remainder?
When neither a small bin nor the unsorted bin can supply a small request, the allocator scans the bin map for the smallest suitable nonempty bin. It splits the best fit into two parts.
- The caller receives the requested chunk.
- The remainder goes into the unsorted bin.
**That remainder becomes the last remainder chunk.**

# Threads and glibc malloc

## Multithreading
Early Linux systems used dlmalloc by default. All threads shared its free lists, so only one could enter the critical section at a time. With ptmalloc2, two threads can allocate concurrently when they have separate heaps and free lists. This arrangement is known as a per-thread arena.

## A worked example
```c
/* Per thread arena example. */
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/types.h>

void* threadFunc(void* arg) {
    printf("Before malloc in thread 1\n");
    getchar();
    char* addr = (char*) malloc(1000);
    printf("After malloc and before free in thread 1\n");
    getchar();
    free(addr);
    printf("After free in thread 1\n");
    getchar();
}

int main() {
    pthread_t t1;
    void* s;
    int ret;
    char* addr;

    printf("Welcome to per thread arena example::%d\n",getpid());
    printf("Before malloc in main thread\n");
    getchar();
    addr = (char*) malloc(1000);
    printf("After malloc and before free in main thread\n");
    getchar();
    free(addr);
    printf("After free in main thread\n");
    getchar();
    ret = pthread_create(&t1, NULL, threadFunc, NULL);
    if(ret)
    {
        printf("Thread creation error\n");
        return -1;
    }
    ret = pthread_join(t1, &s);
    if(ret)
    {
        printf("Thread join error\n");
        return -1;
    }
    return 0;
}
```

This run produced a different result than expected. A kernel version difference may explain the discrepancy.

#### Before the main thread calls `malloc`
```bash
Welcome to per thread arena example::10710
Before malloc in main thread

cat /proc/10710/maps
00400000-00401000 r-xp 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
00600000-00601000 rw-p 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
020c1000-020e2000 rw-p 00000000 00:00 0                                  [heap]
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```

#### After the main thread calls `malloc`
Moving the program break creates the main thread’s heap. A request for just 1,000 bytes produced a 132 KiB heap. This contiguous area belongs to the **main arena**. Further requests use the remaining space. When it runs low, the allocator moves the break again and extends the top chunk to cover the new space. The arena can also shrink when the top chunk gets too large.

> The top chunk is the highest chunk in an arena.

```bash
After malloc and before free in main thread

cat /proc/10710/maps
00400000-00401000 r-xp 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
00600000-00601000 rw-p 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
020c1000-020e2000 rw-p 00000000 00:00 0                                  [heap]
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```

#### After the main thread calls `free`
Here, `free` hands memory back to the library allocator, which places it in a bin in the main arena. A bin is glibc’s free-list structure. The next allocation looks for reusable memory in the bins before asking the kernel for more.
```bash
After free in main thread

00400000-00401000 r-xp 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
00600000-00601000 rw-p 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
020c1000-020e2000 rw-p 00000000 00:00 0                                  [heap]
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```

#### Before `thread1` calls `malloc`
> The thread has already entered its function, so it has a stack. Its heap does not exist yet.
```bash
Before malloc in thread 1


00400000-00401000 r-xp 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
00600000-00601000 rw-p 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
020c1000-020e2000 rw-p 00000000 00:00 0                                  [heap]
7fae130e4000-7fae130e5000 ---p 00000000 00:00 0 
7fae130e5000-7fae138e5000 rw-p 00000000 00:00 0 
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```

#### After `thread1` calls `malloc`
The heap for `thread1` appears in the memory-mapped region. It came from `mmap`, whereas the main thread used `sbrk`. Although the request was for just 1,000 bytes, the mapping occupies 1 MiB of virtual address space. Only 132 KiB is readable and writable. That contiguous region forms the heap for this thread arena.
> In this example, a request above 128 KiB, such as `malloc(132*1024)`, can go directly through `mmap` when the arena lacks sufficient space. This applies to both the main arena and thread arenas.
```bash
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.soAfter malloc and before free in thread 1


00400000-00401000 r-xp 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
00600000-00601000 rw-p 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
020c1000-020e2000 rw-p 00000000 00:00 0                                  [heap]
7fae0c000000-7fae0c021000 rw-p 00000000 00:00 0 
7fae0c021000-7fae10000000 ---p 00000000 00:00 0 
7fae130e4000-7fae130e5000 ---p 00000000 00:00 0 
7fae130e5000-7fae138e5000 rw-p 00000000 00:00 0 
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```

#### After `thread1` calls `free`
The allocator takes the memory back and puts it in a bin in the thread arena. The mapping stays in place.
```bash
After free in thread 1


00400000-00401000 r-xp 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
00600000-00601000 rw-p 00000000 08:01 789522                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/threading
020c1000-020e2000 rw-p 00000000 00:00 0                                  [heap]
7fae0c000000-7fae0c021000 rw-p 00000000 00:00 0 
7fae0c021000-7fae10000000 ---p 00000000 00:00 0 
7fae130e4000-7fae130e5000 ---p 00000000 00:00 0 
7fae130e5000-7fae138e5000 rw-p 00000000 00:00 0 
7fae138e5000-7fae13aa5000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```

## Takeaways
The experiment didn’t quite go as planned, but it illustrates a few points.

1. ptmalloc supports concurrent allocations, and threads can manage their own heaps.

2. The main arena grows via `brk`. Thread arenas use `mmap`.

3. The first allocation reserves a much larger region. Here the main heap was 132 KiB and the thread mapping was 1 MiB, of which 132 KiB was readable and writable.

4. Freed heap space normally goes back to the allocator for management in bins.

# Arenas in glibc malloc

## Arena

### How many arenas are there?
The main thread has the main arena, and other threads can have their own arenas. To keep overhead down, the default limit depends on the number of CPU cores.
```bash
For 32 bit systems:
Number of arena = 2 * number of cores.
For 64 bit systems:
Number of arena = 8 * number of cores.
```

### Multiple arenas
**Sharing and reusing arenas**
Consider a 32-bit application running on a single core with four threads, one main thread and three workers. Since `4 > 2 × 1`, threads may have to share arenas.

How does sharing work in this example?
> 1. On the main thread’s first call to `malloc`, it uses the existing main arena without contention.
> 2. When threads 1 and 2 first call `malloc`, they get new arenas without contention. So far, each thread has its own arena.
> 3. When thread 3 first calls `malloc`, the allocator determines that the limit has been reached and tries to reuse the main arena, arena 1, or arena 2.
> 4. Reuse works as follows.
>    - The allocator walks the arenas and tries to acquire a lock.
>    - If it locks an arena, say the main arena, it returns that arena to the requesting thread.
>    - If none is available, thread 3 blocks until one becomes available.
> 5. On its second call to `malloc`, thread 3 tries the same arena again to improve cache locality. It uses the main arena immediately if available and otherwise waits for it. The main thread and thread 3 now share the main arena.

### Multiple Heaps
Three structures are central to glibc’s allocator.

- [heap_info](https://github.com/sploitfun/lsploits/blob/master/glibc/malloc/arena.c#L59) is the **heap header**. A thread arena usually manages one heap, but it can manage several. Each has its own metadata. When a heap fills up, `mmap` can add another heap at a noncontiguous address.
- [malloc_state](https://github.com/sploitfun/lsploits/blob/master/glibc/malloc/malloc.c#L1671) is the **arena header**. All heaps in a thread arena share it. It records the bins, top chunk, last remainder, and other state.
- [malloc_chunk](https://github.com/sploitfun/lsploits/blob/master/glibc/malloc/malloc.c#L1108) is the **chunk header**. The allocator divides a heap into chunks as requests come in, and each chunk has its own header.

> The main arena does not need `heap_info` because it can extend a single heap with `sbrk` until it reaches the mapped region.  
> Its arena header is a global variable in the data segment of `libc.so`. A thread arena stores its header within its heap.

![](./images/heap_glibc_malloc_bin/threading1.png)
![](./images/heap_glibc_malloc_bin/threading2.png)


# System calls in glibc malloc

## Syscalls used by malloc

### brk
`brk` obtains memory from the kernel by moving the program break. The heap initially starts and ends at the same address, so `start_brk` and `brk` coincide. The allocator does not promise zero-initialized data.

> With ASLR disabled, both point to the end of the data/BSS area (`end_data`).  
> With ASLR enabled, a random offset is added to that address.

![](./images/heap_glibc_malloc_bin/start_brk_brk.png)


```c
/* sbrk and brk example */
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>

int main()
{
        void *curr_brk, *tmp_brk = NULL;

        printf("Welcome to sbrk example:%d\n", getpid());

        /* sbrk(0) gives current program break location */
        tmp_brk = curr_brk = sbrk(0);
        printf("Program Break Location1:%p\n", curr_brk);
        getchar();

        /* brk(addr) increments/decrements program break location */
        brk(curr_brk+4096);

        curr_brk = sbrk(0);
        printf("Program break Location2:%p\n", curr_brk);
        getchar();

        brk(tmp_brk);

        curr_brk = sbrk(0);
        printf("Program Break Location3:%p\n", curr_brk);
        getchar();

        return 0;
}
```
Output
```bash
 ./brk 
Welcome to sbrk example:6699
Program Break Location1:0x21cd000   -> cat map (below)

Program break Location2:0x21ce000

Program Break Location3:0x21cd000
```

```bash
cat /proc/6699/maps
00400000-00401000 r-xp 00000000 08:01 789617                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/brk
00600000-00601000 rw-p 00000000 08:01 789617                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/brk
021ac000-021ce000 rw-p 00000000 00:00 0                                  [heap]
7f0b29077000-7f0b29237000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
7f0b29237000-7f0b29437000 ---p 001c0000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
7f0b29437000-7f0b2943b000 r--p 001c0000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
7f0b2943b000-7f0b2943d000 rw-p 001c4000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
7f0b2943d000-7f0b29441000 rw-p 00000000 00:00 0 
7f0b29441000-7f0b29467000 r-xp 00000000 08:01 2629229                    /lib/x86_64-linux-gnu/ld-2.23.so
7f0b29642000-7f0b29645000 rw-p 00000000 00:00 0 
7f0b29666000-7f0b29667000 r--p 00025000 08:01 2629229                    /lib/x86_64-linux-gnu/ld-2.23.so
7f0b29667000-7f0b29668000 rw-p 00026000 08:01 2629229                    /lib/x86_64-linux-gnu/ld-2.23.so
7f0b29668000-7f0b29669000 rw-p 00000000 00:00 0 
7ffcb750d000-7ffcb752e000 rw-p 00000000 00:00 0                          [stack]
7ffcb7598000-7ffcb759b000 r--p 00000000 00:00 0                          [vvar]
7ffcb759b000-7ffcb759d000 r-xp 00000000 00:00 0                          [vdso]
ffffffffff600000-ffffffffff601000 r-xp 00000000 00:00 0                  [vsyscall]
```

### mmap

`malloc` uses `mmap` to create private anonymous mappings. These provide the calling process with fresh, zero-filled memory.

#### Example
```bash
/* Private anonymous mapping example using mmap syscall */
#include <stdio.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>

void static inline errExit(const char* msg)
{
        printf("%s failed. Exiting the process\n", msg);
        exit(-1);
}

int main()
{
        int ret = -1;
        printf("Welcome to private anonymous mapping example::PID:%d\n", getpid());
        printf("Before mmap\n");
        getchar();
        char* addr = NULL;
        addr = mmap(NULL, (size_t)132*1024, PROT_READ|PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (addr == MAP_FAILED)
                errExit("mmap");
        printf("After mmap\n");
        getchar();

        /* Unmap mapped region. */
        ret = munmap(addr, (size_t)132*1024);
        if(ret == -1)
                errExit("munmap");
        printf("After munmap\n");
        getchar();
        return 0;
}
```

```bash
Before mmap
    00400000-00401000 r-xp 00000000 08:01 789619                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/mmap
    00600000-00601000 rw-p 00000000 08:01 789619                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/mmap
    00f74000-00f95000 rw-p 00000000 00:00 0                                  [heap]
    7f46271b0000-7f4627370000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so


After mmap
    00400000-00401000 r-xp 00000000 08:01 789619                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/mmap
    00600000-00601000 rw-p 00000000 08:01 789619                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/mmap
    00f74000-00f95000 rw-p 00000000 00:00 0                                  [heap]
    7f46271b0000-7f4627370000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so

After munmap
    00400000-00401000 r-xp 00000000 08:01 789619                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/mmap
    00600000-00601000 rw-p 00000000 08:01 789619                             /home/giantbranch/Desktop/CTF/PWN/glibc_malloc/mmap
    00f74000-00f95000 rw-p 00000000 00:00 0                                  [heap]
    7f46271b0000-7f4627370000 r-xp 00000000 08:01 2629237                    /lib/x86_64-linux-gnu/libc-2.23.so
```
The mapping was expected to grow by `0x21000` bytes. The test build showed no such change, and the cause remains unclear. Unmapping should release the additional region and restore the original size.

### Summary

1. In the model shown in Figure 1, `brk` grows the heap toward higher addresses beyond the data segment (`_edata`). Requests below 128 KiB use this path in the example. First we allocate 30 KiB for A, then allocate B. Moving the break reserves virtual space. Physical pages are supplied on demand when an access triggers a page fault. To shrink the heap past A, we must release B first. This can leave gaps in the heap.

![](./images/heap_glibc_malloc_bin/brk_push_edata.jpg)

2. `mmap` finds free virtual address space in the mapping area between the heap and stack. Each independent mapping can be released whenever it is no longer needed.

![](./images/heap_glibc_malloc_bin/mmap_chunk.jpg)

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
