---
title: "Linux Kernel Pwn: Kernel Fundamentals"
description: ""
pubDatetime: 2026-04-11 22:55:41
tags: ["kernel pwn"]
categories: ["Kernel Security"]
---

## Operating System Kernel

The operating system kernel is software that sits between applications and hardware. It schedules system resources, controls I/O devices, handles networking and filesystems, and gives applications convenient interfaces that hide hardware details.

![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/Kernel_Layout.svg)

At the most basic level, both a kernel and a user process consist of code and data in physical memory. The difference is the privilege level at which the CPU executes that code. Kernel code typically has full access to hardware. User code runs with restricted access and may have no direct access at all.

Hardware enforces this distinction. That brings us to **protection rings**.

## Hierarchical protection domains

**Hierarchical protection domains**, also known as protection rings or simply rings, divide access to computer resources into privilege levels.

On CPUs that implement privilege modes in hardware or microcode, hardware generally enforces the rings. They run from the highest privilege, usually ring 0, to the lowest privilege, usually the highest ring number.

Intel CPUs define four levels, from ring 0 through ring 3 in descending order of privilege. Modern operating systems typically use just two. The kernel runs in ring 0, and the CPU executes user process code in ring 3.

![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/ring_model.png)


We can now define the two modes.

- **User mode** means the CPU is running in ring 3 in a user process context.
- **Kernel mode** means the CPU is running in ring 0 in a kernel execution context.

## Switching modes

The CPU has two main ways to change privilege levels.

- **Interrupts and exceptions.** When one occurs in user mode, the CPU enters ring 0 and uses the interrupt descriptor table to find the appropriate handler.
- **Instructions that change privilege.** Examples include `iret` on a return from ring 0 to ring 3 and `sysenter` on entry from ring 3 to ring 0.

Operating systems build system calls on top of these mechanisms. When a user process needs a privileged service, it calls an interface that enters kernel mode so the operating system can perform the requested work.

### From user space to kernel space

A system call, an exception, or an interrupt from a peripheral device can transfer control from user mode to the corresponding kernel handler.

System calls are the direct interface between applications and the kernel. Let’s follow the path of a typical call.

> Once the system call instruction has executed, the CPU is already in kernel mode. The following steps all happen there.

1. `swapgs` exchanges the active GS base with a saved value. This preserves the user base and makes the kernel base available.
2. The kernel saves the current user stack pointer in a per-CPU area and loads the kernel stack pointer from that area into `rsp` or `esp`.
3. It pushes the register values onto the stack. Here’s the relevant [source code](http://elixir.free-electrons.com/linux/v4.12/source/arch/x86/entry/entry_64.S).

```c
 ENTRY(entry_SYSCALL_64)
 /* On x86, SWAPGS_UNSAFE_STACK expands to swapgs. */
 SWAPGS_UNSAFE_STACK

 /* Save the user stack pointer and select the kernel stack. */
 movq %rsp, PER_CPU_VAR(rsp_scratch)
 movq PER_CPU_VAR(cpu_current_top_of_stack), %rsp


/* Push the registers to form a pt_regs structure. */
/* Construct struct pt_regs on stack */
pushq  $__USER_DS      /* pt_regs->ss */
pushq  PER_CPU_VAR(rsp_scratch)  /* pt_regs->sp */
pushq  %r11             /* pt_regs->flags */
pushq  $__USER_CS      /* pt_regs->cs */
pushq  %rcx             /* pt_regs->ip */
pushq  %rax             /* pt_regs->orig_ax */
pushq  %rdi             /* pt_regs->di */
pushq  %rsi             /* pt_regs->si */
pushq  %rdx             /* pt_regs->dx */
pushq  %rcx tuichu    /* pt_regs->cx */
pushq  $-ENOSYS        /* pt_regs->ax */
pushq  %r8              /* pt_regs->r8 */
pushq  %r9              /* pt_regs->r9 */
pushq  %r10             /* pt_regs->r10 */
pushq  %r11             /* pt_regs->r11 */
sub $(6*8), %rsp      /* pt_regs->bp, bx, r12-15 not saved */
```

4. The assembly checks whether the call uses the `x32_abi` interface.

5. The system call number selects the appropriate entry in the global `sys_call_table`, and execution continues in that handler.

> **A quick refresher**
>
> `swapgs` is an x86-64 instruction common in low-level kernel code, particularly in interrupt and exception handlers and at system call entry and exit. It exchanges `GS.base` and `IA32_KERNEL_GS_BASE`.
> - GS is a segment register. In 64-bit mode, its base address is the part that matters here.
> - `IA32_KERNEL_GS_BASE` is a special model-specific register (MSR).
> Here’s the effect of the switch on entry.
> Before the instruction, `GS.base` refers to user data, such as a thread environment block (TEB).
> Afterward, it refers to kernel data, such as the current CPU’s per-CPU area.
>
> **Why does the kernel need this switch?**
> Consider x86-64 Linux and Windows.
> User code can use segment bases for thread-specific data, such as the Windows TEB or data accessed through `%fs` or `%gs` on Linux.
> Kernel code needs quick access to per-CPU data, including the current task and interrupt stacks.
> **Both modes share the hardware GS register. Using the user GS base in kernel code would leave that code accessing user data, which is both unsafe and inconvenient.**
> 
> A few details are worth remembering.
> - Pair the switches on entry from and return to user mode. An unmatched switch can leave the wrong base active and cause crashes or security problems.
> - Nested events such as non-maskable interrupts and double faults require care to avoid an extra switch.
> - `swapgs` changes the GS base and leaves other segment properties alone. Most segment limits are ignored in 64-bit mode.
>
> **In short**
> **The x86-64 kernel uses `swapgs` to switch quickly between user and kernel GS bases, primarily for per-CPU data access.**

### From kernel space to user space

The return path has two main steps.

1. Restore the user GS base with `swapgs`.
2. Resume user code with `sysretq` or `iretq`. The latter needs the saved user context, including CS, EFLAGS/RFLAGS, and ESP/RSP.


## Virtual address space

Modern operating systems generally split virtual address space between user processes and the kernel. Linux typically reserves higher addresses for the kernel and lower addresses for user processes.

Here’s the 32-bit layout.

![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/mm_layout_32.png)

Here’s the 64-bit layout.

![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/mm_layout_64.png)

## Managing process privileges
The kernel schedules resources, provides the environment in which applications run, and manages their privileges.

### Process descriptors

Linux represents a task with the `task_struct` structure defined in `include/linux/sched.h`.

The diagram shows the main parts of a process descriptor.
![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/task_struct.png)

### Process credentials


Take a look at this excerpt from `task_struct`.

```c
/* Process credentials: */

/* Tracer's credentials at attach: */
const struct cred __rcu        *ptracer_cred;

/* Objective and real subjective task credentials (COW): */
const struct cred __rcu        *real_cred;

/* Effective (overridable) subjective task credentials (COW): */
const struct cred __rcu        *cred;
```

The `cred` structure holds process credentials. Its definition appears in `include/linux/cred.h`.

```c
/*
 * The security context of a task
 *
 * The parts of the context break down into two categories:
 *
 *  (1) The objective context of a task.  These parts are used when some other
 *  task is attempting to affect this one.
 *
 *  (2) The subjective context.  These details are used when the task is acting
 *  upon another object, be that a file, a task, a key or whatever.
 *
 * Note that some members of this structure belong to both categories - the
 * LSM security pointer for instance.
 *
 * A task has two security pointers.  task->real_cred points to the objective
 * context that defines that task's actual details.  The objective part of this
 * context is used whenever that task is acted upon.
 *
 * task->cred points to the subjective context that defines the details of how
 * that task is going to act upon another object.  This may be overridden
 * temporarily to point to another security context, but normally points to the
 * same context as task->real_cred.
 */
struct cred {
    atomic_long_t   usage;
    kuid_t      uid;        /* real UID of the task */
    kgid_t      gid;        /* real GID of the task */
    kuid_t      suid;       /* saved UID of the task */
    kgid_t      sgid;       /* saved GID of the task */
    kuid_t      euid;       /* effective UID of the task */
    kgid_t      egid;       /* effective GID of the task */
    kuid_t      fsuid;      /* UID for VFS ops */
    kgid_t      fsgid;      /* GID for VFS ops */
    unsigned    securebits; /* SUID-less security management */
    kernel_cap_t    cap_inheritable; /* caps our children can inherit */
    kernel_cap_t    cap_permitted;  /* caps we're permitted */
    kernel_cap_t    cap_effective;  /* caps we can actually use */
    kernel_cap_t    cap_bset;   /* capability bounding set */
    kernel_cap_t    cap_ambient;    /* Ambient capability set */
#ifdef CONFIG_KEYS
    unsigned char   jit_keyring;    /* default keyring to attach requested
                     * keys to */
    struct key  *session_keyring; /* keyring inherited over fork */
    struct key  *process_keyring; /* keyring private to this process */
    struct key  *thread_keyring; /* keyring private to this thread */
    struct key  *request_key_auth; /* assumed request_key authority */
#endif
#ifdef CONFIG_SECURITY
    void        *security;  /* LSM security */
#endif
    struct user_struct *user;   /* real user ID subscription */
    struct user_namespace *user_ns; /* user_ns the caps and keyrings are relative to. */
    struct ucounts *ucounts;
    struct group_info *group_info;  /* supplementary groups for euid/fsgid */
    /* RCU deletion */
    union {
        int non_rcu;            /* Can we skip RCU deletion? */
        struct rcu_head rcu;        /* RCU deletion hook */
    };
} __randomize_layout;
```

A `cred` structure records four user IDs. They normally have the same value.

1. **Real UID.** Identifies the user who started the process.
2. **Saved UID.** Preserves an effective user ID that the process can later restore.
3. **Effective UID.** Identifies the user whose privileges the process currently exercises. The kernel uses it for permission checks. A process may change its effective identity while running and later drop temporary privileges using its saved identity.
4. **Filesystem UID.** Supplies the user identity for virtual filesystem operations, including file creation.

Group IDs have the same four forms, real, saved, effective, and filesystem. They work much like their user ID counterparts.

### Changing process privileges

Since the kernel manages a process’s privileges through `cred`, changing the credentials associated with the process changes its permissions.

Two functions in `kernel/cred.c` illustrate how the kernel manages credentials.


- `struct cred *prepare_kernel_cred(struct task_struct *daemon)` creates a new credential structure based on a task’s credentials. The argument in this example is a valid process descriptor.
- `int commit_creds(struct cred *new)` installs the new credentials on the current task.

## Loadable kernel modules (LKMs)

Linux has a monolithic kernel. Keeping system services together makes execution efficient, but can complicate extension and maintenance. Building every possible service into the kernel would consume memory even for unused services, and adding one could require rebuilding the entire kernel.

**Loadable kernel modules (LKMs)** provide additional services in kernel space. They can be loaded and unloaded individually, making the kernel easier to extend and maintain.

Common examples include the following.

- Drivers
    - Device drivers
    - Filesystem drivers
    - ...
- Other kernel extensions

Modules use familiar binary formats. Linux uses ELF, Windows uses the PE family of executable formats, and macOS uses Mach-O. Tools such as IDA can analyze these files.

A module can be compiled separately, but it cannot run on its own. At runtime it links into the kernel and executes as part of the kernel in kernel space.

Modules commonly implement filesystems, drivers, and other higher-level kernel features.

> The module mechanism helps Linux retain the efficiency of a monolithic kernel while making individual components easier to extend and maintain.

### Module commands

- **insmod** loads a specified module.
- **rmmod** unloads a specified module.
- **lsmod** lists loaded modules.
- **modprobe** adds or removes modules and resolves dependencies when loading them.

> Many kernel vulnerabilities in CTF challenges occur in LKMs.

## Interacting with the kernel

### System calls

A system call lets a user program request a privileged service such as I/O or interprocess communication. Some library functions sit on top of these calls. For example, `scanf` and `puts` ultimately use I/O operations such as `read` and `write`.

> On this system, the 64-bit and 32-bit system call numbers are listed in `/usr/include/x86_64-linux-gnu/asm/unistd_64.h` and `/usr/include/x86_64-linux-gnu/asm/unistd_32.h`, respectively.
>
> I also recommend the [Linux Syscall Reference](https://syscalls.kernelgrok.com/) for 32-bit register conventions and source code. For 64-bit calls, see the [Linux Syscall64 Reference](https://syscalls64.paolostivanin.com/).


### The `ioctl` system call

Unix-like systems expose many resources as files. Linux provides `ioctl` so processes can use a file descriptor to communicate with a device.

The call handles device-specific I/O operations. Here’s its signature.

```c
int ioctl(int fd, unsigned long request, ...)
```

The first argument is the file descriptor returned by `open`. The second is a request code from the caller. Any remaining arguments depend on the device and the request.

For a device that supports `ioctl`, different request codes and parameters select different operations on the same descriptor.

> **Why use `ioctl`?**
> 
> Most hardware is directly accessible only from kernel space. Standard I/O calls cover common devices, but unusual hardware may need controls that those calls cannot express.
>
> For example, an administrator may need to change a network adapter’s configuration. New devices continually appear, and kernel designers cannot anticipate a dedicated system call for every possible operation.
> 
> Device drivers solve this problem. They run in kernel space and can address the hardware. Through one system call, `ioctl`, an application identifies a device and a request. The driver handles the device-specific details, keeping the number of system calls manageable.

## Common kernel functions

Kernel code cannot call the usual user-space C library directly. Here are some common kernel equivalents.

- `printf()` → `printk()`. Messages go to the kernel log buffer and may also appear on the console. Use `dmesg` to read them.
- `memcpy()` → `copy_from_user()` and `copy_to_user()` for transfers across the user/kernel boundary.
    - `copy_from_user()` moves data from user space into kernel space.
    - `copy_to_user()` moves data from kernel space into user space.
- `malloc()` → `kmalloc()`. This kernel allocation function uses the slab or SLUB allocator.
- `free()` → `kfree()`. It releases memory obtained from `kmalloc()`.

The kernel also tracks process permissions. Recall these two functions.

- `int commit_creds(struct cred *new)`
- `struct cred *prepare_kernel_cred(struct task_struct *daemon)`


The example in the original notes discusses the security implications of replacing a task’s credentials with those of the initial task, which has root privileges.

> For more details, see the [implementation of `prepare_kernel_cred`](https://elixir.bootlin.com/linux/v4.6/source/kernel/cred.c#L594).

Kernel symbol addresses appear in `/proc/kallsyms` or, on older kernels, `/proc/ksyms`. Reading the actual addresses generally requires root privileges.

```shell
$ sudo cat /proc/kallsyms | grep "T commit_creds"
ffffffffbb11ab20 T commit_creds
$ sudo cat /proc/kallsyms | grep "T prepare_kernel_cred"
ffffffffbb11b080 T prepare_kernel_cred
$ sudo cat /proc/kallsyms | grep "D init_cred"
ffffffffbce58840 D init_cred
```

## Mitigation
Like user-space programs, the Linux kernel uses a variety of protection mechanisms.

> Canaries, DEP, PIE, and RELRO are familiar concepts from user-space security.

### General protections

#### KASLR
Kernel address space layout randomization (KASLR) resembles user-space ASLR. The kernel image loads with a randomized offset, described here in 256 MiB increments. Relative offsets within the image stay the same.

In the layout shown here with KASLR disabled, kernel text begins at `0xffffffff81000000` and the direct mapping area begins at `0xffff888000000000`.

See the [x86-64 kernel memory map](https://elixir.bootlin.com/linux/v6.3/source/Documentation/x86/x86_64/mm.rst).

#### FGKASLR

A leaked kernel address can reveal the slide of the entire image under ordinary KASLR. Fine-grained KASLR (FGKASLR) addresses this limitation by rearranging kernel code at function granularity.

#### STACK PROTECTOR

A kernel stack canary, also called a stack cookie, detects stack corruption much like a user-space canary. A failed check can cause a kernel panic.

The kernel typically loads the canary from a fixed offset relative to the GS base.

#### SMAP/SMEP

Supervisor Mode Access Prevention (SMAP) and Supervisor Mode Execution Prevention (SMEP) are usually enabled together. They **restrict kernel access to user data and prevent execution of user pages in supervisor mode**. This helps defend against ret2usr, where the kernel instruction pointer is redirected to user-space code.

Two historical limitations are worth understanding.

- A physical page can have both a user mapping and a kernel direct mapping. The technique known as ret2dir exploits that aliasing.

- On Intel processors, SMEP depends on a control bit in `CR4`. Its protection depends on the integrity of that state. **KPTI adds a separate barrier by marking the user portion of the kernel page tables non-executable.**

> ARM has a related protection called PXN.

#### KPTI

Kernel page-table isolation (KPTI) separates the page tables used in kernel mode from those used in user mode. This changes how the kernel manages address spaces.

**Both sets of tables map user memory. Only the kernel tables map the full kernel.** The user tables retain a small set of kernel mappings for system call entry points, interrupt handling, and related transitions. The diagram shows the layout without KPTI on the left and with it on the right.

![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/kpti.png)


KPTI became a major mitigation for Meltdown, a CPU vulnerability that exposed kernel data through a side channel involving transient execution. Ordinary user code should have been unable to read that data.

**KPTI also removes execute permission from the user portion of the kernel page tables, blocking classic ret2usr.**


### Kernel heap protections

#### Hardened Usercopy

Hardened usercopy checks the bounds of transfers between user and kernel space. **Its main focus is the kernel object being read or written.**

- Does the read extend past the source object?
- Does the write extend past the destination object?

This protection applies to interfaces such as `copy_to_user()` and `copy_from_user()`. Copies entirely within kernel space fall outside its scope.

#### Hardened freelist

Before freelist hardening, a free SLUB object’s next pointer stored the address of the next free object directly. Reading it could disclose a kernel direct-map address. The protection resembles a mechanism introduced in glibc 2.32. In the simplified model here, the stored value combines three inputs using XOR.

- The current free object’s address.
- The next free object’s address.
- A random value associated with the `kmem_cache`.

Modifying the freelist now requires information about both the current location and the per-cache value, making direct manipulation harder.

#### Random freelist

When SLUB receives pages from the buddy allocator, it builds a list of available objects. Without randomization, objects in a fresh slab are linked in address order. Randomizing that order makes the next allocation less predictable.

The important distinction is timing. Randomization happens **when SLUB obtains a fresh slab from the buddy allocator**. The runtime freelist still follows LIFO order.

![](https://ctf-wiki.org/pwn/linux/kernel-mode/figure/freelist_random.png)

#### CONFIG_INIT_ON_ALLOC_DEFAULT_ON

With this build option enabled, the kernel **zeros newly allocated memory** in both the buddy and slab allocators. This reduces disclosure of stale data through uninitialized memory.

> The reported performance cost is between 1% and 7%.

## CTF kernel pwn

A traditional kernel pwn challenge usually comes with three files.

1. `boot.sh` is the shell script that starts the kernel, usually under QEMU. The launch options affect which protections are active.
2. `bzImage` is the compressed kernel binary.
3. `rootfs.cpio` is the filesystem image.

Here’s an example from CISCN 2017, babydriver.

```shell
CISCN2017_babydriver [master●] ls
babydriver.tar
CISCN2017_babydriver [master●] x babydriver.tar
boot.sh
bzImage
rootfs.cpio
CISCN2017_babydriver [master●] ls
babydriver.tar  boot.sh  bzImage  rootfs.cpio
CISCN2017_babydriver [master●] file bzImage
bzImage: Linux kernel x86 boot executable bzImage, version 4.4.72 (atum@ubuntu) #1 SMP Thu Jun 15 19:52:50 PDT 2017, RO-rootFS, swap_dev 0x6, Normal VGA
CISCN2017_babydriver [master●] file rootfs.cpio
rootfs.cpio: gzip compressed data, last modified: Tue Jul  4 08:39:15 2017, max compression, from Unix, original size 2844672
CISCN2017_babydriver [master●] file boot.sh
boot.sh: Bourne-Again shell script, ASCII text executable
CISCN2017_babydriver [master●] bat boot.sh 
───────┬─────────────────────────────────────────────────────────────────────────────────
       │ File: boot.sh
───────┼─────────────────────────────────────────────────────────────────────────────────
   1   │ #!/bin/bash
   2   │ 
   3   │ qemu-system-x86_64 -initrd rootfs.cpio -kernel bzImage -append 'console=ttyS0 ro
       │ ot=/dev/ram oops=panic panic=1' -enable-kvm -monitor /dev/null -m 64M --nographi
       │ c  -smp cores=1,threads=1 -cpu kvm64,+smep
───────┴─────────────────────────────────────────────────────────────────────────────────
```

The main QEMU arguments have the following meanings.

- `-initrd rootfs.cpio` loads the initial filesystem.
- `-kernel bzImage` selects the kernel image.
- `-cpu kvm64,+smep` configures the virtual CPU with SMEP enabled.
- `-m 64M` assigns 64 MiB of RAM to the guest. The default in this example is 128 MiB.

> See `--help` for the other QEMU options.

### Working with a remote CTF environment

A remote challenge often requires transferring a locally built, statically linked binary. The original example used Base64 to carry the file over a text connection.

> **Editorial note.** The runnable remote deployment script and step-by-step instructions for privilege escalation and protection bypass are omitted from this translation.
> Kernel challenges can take longer than typical pwn challenges because file transfer accounts for much of the elapsed time. The original notes discuss binary size and compare musl, uClibc, and hand-written assembly.

## References

- [CTF Wiki – Kernel Mode Basics](https://ctf-wiki.org/pwn/linux/kernel-mode/basic-knowledge/)
- [OS.0x00 – Linux Kernel I, Basic Concepts](https://arttnba3.cn/2021/02/21/OS-0X00-LINUX-KERNEL-PART-I/)
- [PWN.0x00 – Linux Kernel Pwn I, An Introduction to CTF Challenges](https://arttnba3.cn/2021/03/03/PWN-0X00-LINUX-KERNEL-PWN-PART-I/)
- [Linux kernel heap feng shui in 2022](https://duasynt.com/blog/linux-kernel-heap-feng-shui-2022)
- [Wikipedia – Kernel](https://zh.wikipedia.org/wiki/%E5%86%85%E6%A0%B8)
- [Wikipedia – Hierarchical Protection Domains](https://zh.wikipedia.org/wiki/%E5%88%86%E7%BA%A7%E4%BF%9D%E6%8A%A4%E5%9F%9F)
- https://zh.wikipedia.org/wiki/Ioctl
- http://www.freebuf.com/articles/system/54263.html
- https://blog.csdn.net/zqixiao_09/article/details/50839042
- https://yq.aliyun.com/articles/53679
