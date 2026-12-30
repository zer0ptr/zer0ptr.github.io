---
title: "Linux Kernel Pwn: Kernel ROP and KPTI Bypass"
description: ""
pubDatetime: 2026-05-05 13:29:25
tags: ["Pwn", "CTF", "Kernel ROP", "KPTI bypass", "Kernel Pwn"]
categories: ["Kernel Security"]
---

## 0x00 System call entry and return

This section compares the entry and return paths for `int 0x80` and `syscall`. It focuses on the instructions and the CPU state they preserve.

### int 0x80

The traditional `int 0x80` path uses a software interrupt. The CPU looks up vector `0x80` in the interrupt descriptor table. On a privilege change it switches to the kernel stack specified by `tss.ss0:tss.esp0`. The gate’s segment selector identifies a descriptor in the GDT or LDT. The processor loads the code segment and entry offset, saves the user context on the kernel stack, and enters the handler. The saved state includes SS, SP, EFLAGS, CS, and IP, with an error code for exceptions that supply one. After saving registers, the entry code typically uses `SET_KERNEL_GS` to establish the kernel GS base.

On the return path, `SWAPGS` exchanges the kernel and user GS bases. The `iret` instruction restores the saved context, including the instruction pointer, code segment, flags, stack pointer, and stack segment.

The 64-bit return path uses `iretq`. After the GS switch, the interrupt return frame has the following layout.

```text
rsp ---> rip 
         cs
         rflags
         rsp
         ss
```

### syscall

According to the Intel SDM, `syscall` saves the address of the next instruction in `rcx` and the current `rflags` in `r11`. It masks the flags using `IA32_FMASK`, loads the entry address from `IA32_LSTAR` into `rip`, and derives `cs` and `ss` from `IA32_STAR[47:32]`. The stack segment follows the code segment in the GDT, so its selector is eight greater.

The kernel initializes `IA32_LSTAR` (`MSR_LSTAR`) and `IA32_STAR` (`MSR_STAR`) in `syscall_init` in `arch/x86/kernel/cpu/common.c`.

```c
void syscall_init(void)
{
    wrmsr(MSR_STAR, 0, (__USER32_CS << 16) | __KERNEL_CS);
    wrmsrl(MSR_LSTAR, (unsigned long)entry_SYSCALL_64);

#ifdef CONFIG_IA32_EMULATION
    wrmsrl(MSR_CSTAR, (unsigned long)entry_SYSCALL_compat);
    /*
     * This only works on Intel CPUs.
     * On AMD CPUs these MSRs are 32-bit, CPU truncates MSR_IA32_SYSENTER_EIP.
     * This does not cause SYSENTER to jump to the wrong location, because
     * AMD doesn't allow SYSENTER in long mode (either 32- or 64-bit).
     */
    wrmsrl_safe(MSR_IA32_SYSENTER_CS, (u64)__KERNEL_CS);
    wrmsrl_safe(MSR_IA32_SYSENTER_ESP, 0ULL);
    wrmsrl_safe(MSR_IA32_SYSENTER_EIP, (u64)entry_SYSENTER_compat);
#else
    wrmsrl(MSR_CSTAR, (unsigned long)ignore_sysret);
    wrmsrl_safe(MSR_IA32_SYSENTER_CS, (u64)GDT_ENTRY_INVALID_SEG);
    wrmsrl_safe(MSR_IA32_SYSENTER_ESP, 0ULL);
    wrmsrl_safe(MSR_IA32_SYSENTER_EIP, 0ULL);
#endif

    /* Flags to clear on syscall */
    wrmsrl(MSR_SYSCALL_MASK,
           X86_EFLAGS_TF|X86_EFLAGS_DF|X86_EFLAGS_IF|
           X86_EFLAGS_IOPL|X86_EFLAGS_AC|X86_EFLAGS_NT);
}
```

The upper half of `MSR_STAR` contains two 16-bit selector fields. Bits 32–47 hold the kernel code selector, `__KERNEL_CS`, and bits 48–63 hold the user selector base, `__USER32_CS`. The kernel and user fields supply the segment selectors for entry and return, respectively.

Execution then continues at `entry_SYSCALL_64`.

```c
ENTRY(entry_SYSCALL_64)
 /* On x86, SWAPGS_UNSAFE_STACK expands to swapgs. */
 SWAPGS_UNSAFE_STACK

 /* Save the user stack pointer and switch to the kernel stack. */
 movq %rsp, PER_CPU_VAR(rsp_scratch)
 movq PER_CPU_VAR(cpu_current_top_of_stack), %rsp


/* Push registers to form a pt_regs structure. */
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

.......
.......
```

First, `swapgs` exchanges the active GS base with its saved counterpart. This preserves the user value while making the kernel base available.

The entry code saves the user stack pointer in per-CPU storage and loads the kernel stack pointer from that storage into `rsp` or `esp`.

Finally, it pushes the register values onto the stack.

The next excerpt shows the return path.

```
LOCKDEP_SYS_EXIT   // CONFIG_DEBUG_LOCK_ALLOC controls lock debugging on syscall exit.
    TRACE_IRQS_ON       /* user mode is traced as IRQs on */
    movq    RIP(%rsp), %rcx
    movq    EFLAGS(%rsp), %r11

    RESTORE_C_REGS_EXCEPT_RCX_R11
    // Restore general registers except rcx (return address) and r11 (saved flags).

    /* Restore the user stack pointer from the saved frame. */
    movq    RSP(%rsp), %rsp

    USERGS_SYSRET64
   /* USERGS_SYSRET64 expands to swapgs and sysret. */
```

The counterpart to `syscall` is `sysret`. It restores `rip` from `rcx` and `rflags` from `r11`. It derives the user segment selectors from `IA32_STAR[63:48]`. The instruction leaves `esp` or `rsp` untouched, so the return code must already have restored the user stack and switched GS bases.

In short, the `sysret` path relies on the saved user instruction pointer, flags, stack pointer, and GS base.

## 0x01 About KPTI

### Where it started

Each process has its own page tables. The `CR3` register identifies the active root.

Older Linux kernels kept all kernel mappings present while applications ran, with access restricted by privilege. User and kernel space shared a page global directory (PGD). System calls and interrupts could therefore enter the kernel without the overhead of switching page tables and flushing the TLB on each transition.

Although ordinary user accesses were blocked, side channels on Intel x86 processors could still reveal information about kernel mappings and potentially undermine KASLR.

### KPTI

Kernel page-table isolation (KPTI) addresses this exposure by separating user and kernel page tables.

With KPTI, each process has two sets of page tables. The kernel tables map both kernel and user space, with SMEP and SMAP restricting access to user pages. The user tables map user space and just enough kernel code and data to handle transitions such as interrupt entry and exit.

An interrupt arriving in user mode requires a switch to the kernel address space through `CR3`. The interrupt entry path must be fast. In the implementation shown here, both PGDs occupy one aligned 8 KiB region, with the kernel PGD in the lower half and the user PGD in the upper half. Their addresses differ in a single bit, the thirteenth bit counting from one, making the switch cheap.

![](./images/kpti-bypass/1.png)

Both sets of tables fully map user memory. Only the kernel tables map all of kernel memory. The user tables retain a small set of kernel mappings for system calls and interrupts. The illustration compares the layout before KPTI on the left with the isolated layout on the right.
![](./images/kpti-bypass/kpti.png)


> KPTI also marks the top-level entries for user space in the kernel page tables as non-executable (NX). This blocks the classic ret2usr approach.
>
> ### swap CR3

Let’s look at `entry_SYSCALL_64` in a kernel built with KPTI.

```c
ENTRY(entry_SYSCALL_64)
    /*
     * Interrupts are off on entry.
     * We do not frame this tiny irq-off block with TRACE_IRQS_OFF/ON,
     * it is too small to ever cause noticeable irq latency.
     */
    SWAPGS_UNSAFE_STACK
    // Select the kernel page tables on entry.
    SWITCH_KERNEL_CR3_NO_STACK
    /*
     * A hypervisor implementation might want to use a label
     * after the swapgs, so that it can do the swapgs
     * for the guest and jump here on syscall.
     */
GLOBAL(entry_SYSCALL_64_after_swapgs)
    // Save the user stack pointer in the per-CPU rsp_scratch variable.
    movq    %rsp, PER_CPU_VAR(rsp_scratch)
    // Load the kernel stack pointer.
    movq    PER_CPU_VAR(cpu_current_top_of_stack), %rsp

    TRACE_IRQS_OFF

    /* Construct struct pt_regs on stack */
    pushq   $__USER_DS          /* pt_regs->ss */
    pushq   PER_CPU_VAR(rsp_scratch)    /* pt_regs->sp */
    pushq   %r11                /* pt_regs->flags */
    pushq   $__USER_CS          /* pt_regs->cs */
    pushq   %rcx                /* pt_regs->ip */
    pushq   %rax                /* pt_regs->orig_ax */
    pushq   %rdi                /* pt_regs->di */
    pushq   %rsi                /* pt_regs->si */
    pushq   %rdx                /* pt_regs->dx */
    pushq   %rcx                /* pt_regs->cx */
    pushq   $-ENOSYS            /* pt_regs->ax */
    pushq   %r8             /* pt_regs->r8 */
    pushq   %r9             /* pt_regs->r9 */
    pushq   %r10                /* pt_regs->r10 */
    pushq   %r11                /* pt_regs->r11 */
    // Reserve space for r12-r15, rbp, and rbx.
    sub $(6*8), %rsp            /* pt_regs->bp, bx, r12-15 not saved */

    /*
     * If we need to do entry work or if we guess we'll need to do
     * exit work, go straight to the slow path.
     */
    movq    PER_CPU_VAR(current_task), %r11
    testl   $_TIF_WORK_SYSCALL_ENTRY|_TIF_ALLWORK_MASK, TASK_TI_flags(%r11)
    jnz entry_SYSCALL64_slow_path

entry_SYSCALL_64_fastpath:
    /*
     * Easy case: enable interrupts and issue the syscall.  If the syscall
     * needs pt_regs, we'll call a stub that disables interrupts again
     * and jumps to the slow path.
     */
    TRACE_IRQS_ON
    ENABLE_INTERRUPTS(CLBR_NONE)
#if __SYSCALL_MASK == ~0
    // Check the syscall number and branch to label 1 if it exceeds the limit.
    cmpq    $__NR_syscall_max, %rax
#else
    andl    $__SYSCALL_MASK, %eax
    cmpl    $__NR_syscall_max, %eax
#endif
    ja  1f              /* return -ENOSYS (already in pt_regs->ax) */
    // The normal calling convention takes argument four in rcx. Move it from r10.
    movq    %r10, %rcx

    /*
     * This call instruction is handled specially in stub_ptregs_64.
     * It might end up jumping to the slow path.  If it jumps, RAX
     * and all argument registers are clobbered.
     */
    // Call the corresponding function in the syscall table.
    call    *sys_call_table(, %rax, 8)
.Lentry_SYSCALL_64_after_fastpath_call:
    // Save the return value in the stack frame.
    movq    %rax, RAX(%rsp)
1:

    /*
     * If we get here, then we know that pt_regs is clean for SYSRET64.
     * If we see that no exit work is required (which we are required
     * to check with IRQs off), then we can go straight to SYSRET64.
     */
    DISABLE_INTERRUPTS(CLBR_NONE)
    TRACE_IRQS_OFF
    movq    PER_CPU_VAR(current_task), %r11
    testl   $_TIF_ALLWORK_MASK, TASK_TI_flags(%r11)
    jnz 1f

    LOCKDEP_SYS_EXIT   // CONFIG_DEBUG_LOCK_ALLOC controls lock debugging on syscall exit.
    TRACE_IRQS_ON       /* user mode is traced as IRQs on */
    movq    RIP(%rsp), %rcx
    movq    EFLAGS(%rsp), %r11
    RESTORE_C_REGS_EXCEPT_RCX_R11
    // Restore general registers except rcx (return address) and r11 (saved flags).
    /*
     * This opens a window where we have a user CR3, but are
     * running in the kernel.  This makes using the CS
     * register useless for telling whether or not we need to
     * switch CR3 in NMIs.  Normal interrupts are OK because
     * they are off here.
     */
    SWITCH_USER_CR3    // Switch back to the user page tables on exit.
    /* Restore the user stack pointer from the saved frame. */
    movq    RSP(%rsp), %rsp
    USERGS_SYSRET64
   /* USERGS_SYSRET64 expands to swapgs and sysret. */

........
........
```

Both entry and exit now include macros that switch `CR3`. Here’s the assembly for `SWITCH_KERNEL_CR3_NO_STACK`.

```c
mov     rdi, cr3
nop
nop
nop
nop
nop
and     rdi, 0xFFFFFFFFFFFFE7FF
mov     cr3, rdi
```

The mask `FFFFFFFFFFFFE7FF` clears the twelfth and thirteenth bits, counting from one. The notes discuss the lower bit in relation to `CR4.PCIDE`. The important one for the diagram is the thirteenth. Clearing it moves the PGD address down by `0x1000`, from the user PGD to the kernel PGD.

Here’s the corresponding assembly for `SWITCH_USER_CR3`.

```c
mov     rdi, cr3
or      rdi, 1000h
mov     cr3, rdi
```

## 0x02 KPTI Bypass

With KPTI enabled, a return through `iretq` or `sysret` with the wrong page tables active can cause a segmentation fault and terminate the process.

The original discussion compares two return paths. One manipulates the page-table register directly. The other uses the kernel’s existing return-to-user-mode routine. Both illustrate why the active address space has to match the context being restored.

> **Editorial note.** This translation omits the operational bypass sequences, gadget addresses, and crafted stack layout.
