---
title: "Linux Kernel Pwn: Learning the Basics with the Core Challenge"
description: ""
pubDatetime: 2026-05-02 19:07:46
tags: ["CTF","Pwn", "Kernel ROP", "Qiangwang Cup", "Kernel Pwn"]
categories: ["Kernel Security"]
excerpt: ""
---

## Getting the tools ready

### vmlinux-to-elf

This tool turns a vmlinux, vmlinuz, bzImage, or zImage kernel image into an ELF file with recovered function and variable symbols for analysis.

```bash
sudo apt install python3-pip
sudo pip3 install --upgrade lz4 zstandard git+https://github.com/clubby789/python-lzo@b4e39df
sudo pip3 install --upgrade git+https://github.com/marin-m/vmlinux-to-elf
```
Usage
```bash
vmlinux-to-elf <input_kernel.bin> <output_kernel.elf>
```

### ropper
I use ropper to find gadgets. In my tests it was faster than ROPgadget.

```bash
# Installation
pip3 install ropper

# Save the output to g1.
ropper --file ./vmlinux --nocolor > g1
```

### extract-vmlinux

This script extracts `vmlinux` from images such as `bzImage`. You’ll find it in the `scripts` directory of the kernel source tree.

```bash
./extract-vmlinux ./bzImage > vmlinux
```

### GDB

Looking up kernel symbol addresses

```bash
grep prepare_kernel_cred  /proc/kallsyms
grep commit_creds  /proc/kallsyms
```
![](./images/kernel-pwn-easy/1.png)

There are several ways to find the base address of a loaded driver.

```bash
cat /proc/modules
grep module_name /proc/modules
```

First, I made the following changes to `run.sh`.

- Optionally add `nokaslr` to disable address randomization in the guest.
- Add `-s` to enable QEMU’s GDB server. The more general option is `-gdb dev`. A common setup listens over TCP, and `-s` is shorthand for `-gdb tcp::1234`.

```bash
#!/bin/bash

exec qemu-system-x86_64 \
    -cpu kvm64 \
    -m 256M \
    -nographic \
    -kernel ~/Desktop/kernel-pwn-lab/linux-5.15.153/arch/x86/boot/bzImage \
    -append "console=ttyS0 panic=-1 pti=off nokaslr quiet" \
    -monitor /dev/null \
    -initrd ~/Desktop/kernel-pwn-lab/initramfs.cpio.gz \
    -net user \
    -net nic \
    -s
```

Start QEMU and connect GDB to the guest’s debugging server. The `-q` flag suppresses the banner and `-ex` runs a command as soon as GDB starts.

```bash
gdb -q -ex "target remote localhost:1234" 
```

![](./images/kernel-pwn-easy/2.png)

After the kernel boots, use `add-symbol-file` to load the module symbols.

```bash
add-symbol-file vmlinux addr_of_vmlinux 
add-symbol-file ./your_module.ko addr_of_ko
```

## A first kernel challenge

I used the classic [Qiangwang Cup 2018 – core](/attachment/QWB2018-core/core_give.tar.gz) challenge.

First I unpacked the filesystem. Despite its `core.cpio` name, the archive was gzip-compressed, so I ran `gunzip` first.

```bash
mv core.cpio ./core.cpio.gz
gunzip core.cpio.gz
cpio -idmv < core.cpio
```

The `init` script schedules a shutdown after two minutes and starts an ordinary shell with UID 1000. It restricts kernel logs through `dmesg` and direct access to `/proc/kallsyms`. The challenge also saves the symbol listing in `/tmp/kallsyms` during initialization, so it’s still available for inspection.

To make debugging easier, I tried editing `init` and repacking the filesystem. I commented out the `poweroff` lines and changed the UID in `setsid /bin/cttyhack setuidgid 1000 /bin/sh` from 1000 to 0. That should remove the timeout and start a root shell inside the test VM.

Here’s the modified `init`.

```shell
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs none /dev
/sbin/mdev -s
mkdir -p /dev/pts
mount -vt devpts -o gid=4,mode=620 none /dev/pts
chmod 666 /dev/ptmx
cat /proc/kallsyms > /tmp/kallsyms
echo 1 > /proc/sys/kernel/kptr_restrict
echo 1 > /proc/sys/kernel/dmesg_restrict
ifconfig eth0 up
udhcpc -i eth0
ifconfig eth0 10.0.2.15 netmask 255.255.255.0
route add default gw 10.0.2.2 
insmod /core.ko

# poweroff -d 120 -f &
setsid /bin/cttyhack setuidgid 0 /bin/sh
echo 'sh end!\n'
umount /proc
umount /sys

# poweroff -d 0  -f
```

Repacking the filesystem

```bash
./gen_cpio.sh ./mycore.cpio.gz
gunzip mycore.cpio.gz
cpio -idmv < mycore.cpio
```

I then replaced `core.cpio` with `mycore.cpio` in `start.sh`. The guest should now boot without the automatic shutdown and give us a root shell.

> **Test result.** With the modified startup script, the guest repeatedly rebooted.

### Analyzing the module

`init_module` registers `/proc/core` and `exit_core` removes it.

```c
// Alternative name is 'init_core'
__int64 init_module()
{
  core_proc = proc_create("core", 438, 0, &core_fops);
  printk(&unk_2DE);
  return 0;
}
```

```c
// Alternative name is 'exit_core'
__int64 cleanup_module()
{
  __int64 result; // rax

  if ( core_proc )
    return remove_proc_entry("core");
  return result;
}
```

`core_ioctl` dispatches requests according to the operation code.

```c
__int64 __fastcall core_ioctl(__int64 a1, int a2, __int64 a3)
{
  switch ( a2 )
  {
    case 1719109787:
      core_read(a3);
      break;
    case 1719109788:
      printk(&unk_2CD);
      off = a3;
      break;
    case 1719109786:
      printk(&unk_2B3);
      core_copy_func(a3);
      break;
  }
  return 0;
}
```


`core_read` copies 64 bytes starting at `v4[off]` into `a1`, a buffer in user space. The caller controls the global offset, and an out-of-bounds read can expose stack data, including the canary and kernel addresses.

```c
unsigned __int64 __fastcall core_read(__int64 a1)
{
  char *v2; // rdi
  __int64 i; // rcx
  unsigned __int64 result; // rax
  char v5[64]; // [rsp+0h] [rbp-50h] BYREF
  unsigned __int64 v6; // [rsp+40h] [rbp-10h]

  v6 = __readgsqword(0x28u);
  printk(&unk_25B);
  printk(&unk_275);
  v2 = v5;
  for ( i = 16; i; --i )
  {
    *(_DWORD *)v2 = 0;
    v2 += 4;
  }
  strcpy(v5, "Welcome to the QWB CTF challenge.\n");
  result = copy_to_user(a1, &v5[off], 64);
  if ( !result )
    return __readgsqword(0x28u) ^ v6;
  __asm { swapgs }
  return result;
}
```


`core_copy_func()` copies data from the global `name` buffer into a local variable. The caller supplies a signed 64-bit length, but `qmemcpy` uses an unsigned 16-bit length. That mismatch lets a negative input become a large copy and overflow the stack.

```c
__int64 __fastcall core_copy_func(__int64 a1)
{
  __int64 result; // rax
  _QWORD v2[10]; // [rsp+0h] [rbp-50h] BYREF

  v2[8] = __readgsqword(0x28u);
  printk(&unk_215);
  if ( a1 > 63 )
  {
    printk(&unk_2A1);
    return 0xFFFFFFFFLL;
  }
  else
  {
    result = 0;
    qmemcpy(v2, &name, (unsigned __int16)a1);
  }
  return result;
}
```

`core_write()` fills the global `name` buffer. Together, the write and copy functions allow user-supplied data to reach the kernel stack.

```c
__int64 __fastcall core_write(__int64 a1, __int64 a2, unsigned __int64 a3)
{
  printk(&unk_215);
  if ( a3 <= 0x800 && !copy_from_user(&name, a2, a3) )
    return (unsigned int)a3;
  printk(&unk_230);
  return 4294967282LL;
}
```


### Reading the challenge solution

> The challenge starts the compiled program as an ordinary user with UID 1000. Its goal is to demonstrate a change in privilege inside the VM.
> The analysis below follows an existing solution to the challenge.

> **Editorial note.** This translation retains the module analysis and observations from the CTF. The executable privilege-escalation program, concrete return-chain construction, and instructions for replaying it are omitted.

A symbol’s address in `vmlinux` reflects the image’s fixed link address. The live virtual address shown in `/proc/kallsyms` can differ because of kernel address randomization.

![](./images/kernel-pwn-easy/3.png)


The example saves the user context, including the code segment and flags, so execution can return to user space. It opens the entry registered by `core.ko` and examines the kernel’s credential-management routines. The difference between the image’s link address and its runtime address matters throughout this analysis.

> One detail is easy to miss in IDA. `core_ioctl` dispatches `core_read` and `core_copy_func`, but `core_write` is a separate file operation. Ordinary writes to the file descriptor reach it through the kernel’s file interface.

The first issue visible in the trace is information disclosure. An unchecked offset lets the copy reach the stack canary and nearby kernel data.
For dynamic analysis, I opened `vmlinux` in GDB and loaded `core.ko` as a symbol file so the module functions were available by name.

> The modified startup script did not reliably disable the two-minute timeout or start a root shell. The following observations are based on the referenced writeups.

![](./images/kernel-pwn-easy/4.png)
![](./images/kernel-pwn-easy/5.png)

In the guest debugging session, the breakpoint in `core_ioctl` fired as expected.

![](./images/kernel-pwn-easy/6.png)
After `copy_to_user` returned, `rbx` pointed into the user stack. The 64-byte copy included the canary and adjacent kernel data.

![](./images/kernel-pwn-easy/7.png)

The next part of the original solution uses return-oriented programming (ROP). It discusses how the calling convention and the side effects of short instruction sequences affect the chain.

The trace after `core_copy_func` showed that the copied data had reached the kernel stack.

![](./images/kernel-pwn-easy/8.png)

The return to user mode involves three instructions in this trace, `swapgs`, `popfq`, and `iretq`.

First, `swapgs` switches the GS base. The screenshots show the state before and after.

![](./images/kernel-pwn-easy/9.png)
![](./images/kernel-pwn-easy/10.png)

`popfq` loads a word from the stack into the flags register. Here it’s a side effect of the instruction sequence. The later `iretq` restores the flags again.

![](./images/kernel-pwn-easy/11.png)
![](./images/kernel-pwn-easy/12.png)
`iretq` restores the instruction pointer, code segment, flags, stack pointer, and stack segment on the transition back to user mode. That’s why the example saves the original context at the start.

For the final check, the original test used the ordinary UID 1000 shell in the guest so that a root shell supplied by the startup script couldn’t be mistaken for a successful result.

![](./images/kernel-pwn-easy/13.png)

The challenge run ended with elevated privileges.

## References

- https://ctf-wiki.org/pwn/linux/kernel-mode/exploitation/rop/rop/
- https://collectcrop.github.io/blog/2025/02/22/kernel-pwn%E5%88%9D%E6%8E%A2/#%E5%BC%BA%E7%BD%91%E6%9D%AF-2018---core
