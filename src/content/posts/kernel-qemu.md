---
title: "Linux Kernel Pwn: Setting Up a Kernel Runtime Environment in QEMU"
description: ""
pubDatetime: 2026-05-02 10:56:57
tags: ["kernel pwn"]
categories: ["Kernel Security"]
---

## Setting up the kernel runtime

QEMU is a popular open-source virtual machine monitor. It can emulate several architectures and use KVM for hardware-assisted virtualization on the host architecture.

This chapter sets up a debugging environment with QEMU. We need three things to boot and debug Linux, a kernel image, QEMU, and a filesystem.

### Installing QEMU

First, install the required utilities.

```shell
sudo apt install gcc-9
sudo apt install g++-9
sudo apt install make
sudo apt install cmake
sudo apt install python3-venv
sudo apt install python3-pip
```
Then install QEMU and KVM.

```shell
sudo apt install qemu qemu-kvm virt-manager bridge-utils
```

For this setup, add your user to the `libvirt-kvm` and `libvirt` groups.

```shell
sudo useradd -g $USER libvirt
sudo useradd -g $USER libvirt-kvm
```

### Building a minimal filesystem with BusyBox

[BusyBox](https://www.busybox.net/) bundles over 300 common Linux commands and utilities, including `ls`, `cat`, and `echo`. It’s smaller and easier to configure than the GNU core utilities found in many distributions, making it a good fit for our minimal user space.

#### Building BusyBox

> BusyBox may fail to compile on hosts running newer kernels. Someone [reported this issue](https://lists.busybox.net/pipermail/busybox-cvs/2024-January/041752.html) back in January 2024, and it was still open when I wrote these notes.
>
> If the build fails, try an older kernel or download a prebuilt binary.

##### Downloading and compiling the source
Choose a release from busybox.net. I used `1.36.0`.
```shell
wget https://busybox.net/downloads/busybox-1.36.0.tar.bz2
```
Extract the archive.
```shell
tar -jxvf busybox-1.36.0.tar.bz2 
```
From the source root, run the following command to open the configuration menu.
```shell
make menuconfig
```
Select `Settings` → `Build static binary (no shared libs)`. Our minimal system contains BusyBox without a separate libc installation, so the binary must be statically linked.
> Optional settings include disabling `Support mounting NFS file systems on Linux <2.6.23 (NEW)` under Linux System Utilities and `inetd` under Networking Utilities.

Now build BusyBox.
```shell
make -j$(nproc)
make install
```
The build creates an `_install` directory. We’ll use it as the starting point for the filesystem.

#### Configuring the filesystem

Start by creating the basic directory structure under `_install`.

```shell
cd _install
mkdir -pv {bin,sbin,etc,proc,sys,dev,home/ctf,root,tmp,lib64,lib/x86_64-linux-gnu,usr/{bin,sbin}}
touch etc/inittab
mkdir etc/init.d
touch etc/init.d/rcS
chmod +x ./etc/init.d/rcS
```
Put the following entries in `./etc/inittab`.
```shell
::sysinit:/etc/init.d/rcS
::askfirst:/bin/login
::ctrlaltdel:/sbin/reboot
::shutdown:/sbin/swapoff -a
::shutdown:/bin/umount -a -r
::restart:/sbin/init
```
The file names `etc/init.d/rcS` as the system initialization script. The script mounts filesystems, sets directory permissions, and prepares an unprivileged user environment.
```shell
#!/bin/sh
chown -R root:root /
chmod 700 /root
chown -R ctf:ctf /home/ctf

mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs tmpfs /tmp
mkdir /dev/pts
mount -t devpts devpts /dev/pts

echo 1 > /proc/sys/kernel/dmesg_restrict
echo 1 > /proc/sys/kernel/kptr_restrict

echo -e "\nBoot took $(cut -d' ' -f1 /proc/uptime) seconds\n"

cd /home/ctf
su ctf -c sh

poweroff -d 0  -f
```
Make the script executable. This is also where I usually put any environment-specific initialization.
```shell
chmod +x ./etc/init.d/rcS
```
Next, configure the accounts, groups, and a filesystem mount. We’ll have two groups, `root` and `ctf`, and two users with the same names.
```shell
echo "root:x:0:0:root:/root:/bin/sh" > etc/passwd
echo "ctf:x:1000:1000:ctf:/home/ctf:/bin/sh" >> etc/passwd
echo "root:x:0:" > etc/group
echo "ctf:x:1000:" >> etc/group
echo "none /dev/pts devpts gid=5,mode=620 0 0" > etc/fstab
```

#### Packaging the filesystem

This section covers packaging a `qcow2` image. The boot examples below also cover existing `ext4` images and `cpio` archives.

##### QCOW2

QEMU Copy-on-Write version 2 (QCOW2) is a common QEMU disk format. This command creates an image of the specified size.

```shell
qemu-img create -f qcow2 rootfs.qcow2 64M
```
Next, attach the image as a network block device.

> You may need to load the following kernel module first.
> ```shell
> sudo modprobe nbd max_part=8
> ```
```shell
sudo qemu-nbd -c /dev/nbd0 ./rootfs.qcow2
```
Format the attached image with your preferred filesystem. I used ext4.
```shell
sudo mkfs.ext4 /dev/nbd0
```
Mount the device as usual.
```shell
sudo mount /dev/nbd0 /mnt
```
Copy in the filesystem we built earlier.
```shell
sudo cp -auv . /mnt
sudo chown -R root:root /mnt/
sudo chmod 700 /mnt/root
sudo chown -R 1000:1000 /mnt/home/ctf/
```
If the image is inside the source tree, use the following copy command instead.
```shell
sudo rsync -av --exclude='rootfs.qcow2' _install/ /mnt/
```
Exclude `rootfs.qcow2` so the image doesn’t fill up with a copy of itself.

Set the permissions.
```shell
sudo chown -R root:root /mnt/
sudo chmod 700 /mnt/root
sudo chown -R 1000:1000 /mnt/home/ctf/ 2>/dev/null
```

Finally, unmount the filesystem and disconnect the network block device.

```shell
sudo umount /mnt
sync
sudo qemu-nbd -d /dev/nbd0
```
### Booting the kernel

The following script boots the Linux kernel we compiled earlier with our new filesystem image.

```shell
#!/bin/sh
qemu-system-x86_64 \
    -m 128M \
    -kernel ./bzImage \
    -hda ./rootfs.qcow2 \
    -monitor /dev/null \
    -append "root=/dev/sda rw rdinit=/sbin/init console=ttyS0 oops=panic panic=1 loglevel=3 quiet kaslr" \
    -cpu kvm64,+smep \
    -smp cores=2,threads=1 \
    -nographic \
    -snapshot \
    -s
```
Here’s what the options mean. The QEMU manual has the full details.

- `-m` sets the guest’s memory size.
- `-kernel` points to the kernel image.
- `-hda` supplies the filesystem image. Presenting the QCOW2 image as a disk gives us a setup closer to a physical machine.
- `-monitor` redirects the monitor to a host device. In a CTF, sending it to `/dev/null` prevents direct access to the flag through the monitor.
- `-append` passes boot arguments to the kernel.
  - `root=/dev/sda rw` identifies the root device and mounts it read-write. In this setup, the disk supplied with `-hda` appears as `/dev/sda`.
  - `kaslr` enables kernel address randomization. For debugging, the example also uses `nokaslr` to disable it.
  - `rdinit` names the first process. Here that’s `/sbin/init`, which runs `/etc/init.d/rcS` with our configuration.
  - `loglevel=3` and `quiet` suppress routine log output.
  - `console=ttyS0` selects `/dev/ttyS0` as the console so we can use the terminal as soon as the guest starts.
- `-cpu` sets CPU features. This example enables SMEP.
- `-smp` configures symmetric multiprocessing with two cores and one thread per core.
- `-nographic` runs without a graphical display. QEMU redirects serial output to our terminal.
- `-snapshot` keeps changes to the guest filesystem from being written back to the disk image.
- `-s` is shorthand for `-gdb tcp::1234`. We can connect to that port with GDB.

Here’s what the guest looks like after boot.
![](./images/kernel-qemu/1.png)

For an ext4 image, use the following variant of the launch script.
```shell
#!/bin/sh
qemu-system-x86_64 \
    -m 128M \
    -kernel ./bzImage \
    -hda  ./rootfs.img \
    -monitor /dev/null \
    -append "root=/dev/sda rw rdinit=/sbin/init console=ttyS0 oops=panic panic=1 loglevel=3 quiet kaslr" \
    -cpu kvm64,+smep \
    -smp cores=2,threads=1 \
    -nographic \
    -snapshot \
    -s
```
Only the disk argument changes.

- `-hda` now points to the ext4 image.

For a cpio archive, adjust the launch script as follows.
```shell
#!/bin/sh
qemu-system-x86_64 \
    -m 128M \
    -kernel ./bzImage \
    -initrd  ./rootfs.cpio \
    -monitor /dev/null \
    -append "root=/dev/ram rdinit=/sbin/init console=ttyS0 oops=panic panic=1 loglevel=3 quiet kaslr" \
    -cpu kvm64,+smep \
    -smp cores=2,threads=1 \
    -nographic \
    -snapshot \
    -s
```
Two arguments change.

- `-initrd` points to the cpio archive that the kernel loads into memory as an initramfs.
- `-append` now specifies `root=/dev/ram` because this setup uses an in-memory filesystem.

If the monitor is available, press Ctrl+A followed by C to open it. The monitor offers a number of useful commands.
```shell
~ $ QEMU 9.1.2 monitor - type 'help' for more information
(qemu) help
announce_self [interfaces] [id] -- Trigger GARP/RARP announcements
balloon target -- request VM to change its memory allocation (in MB)
block_job_cancel [-f] device -- stop an active background block operation (use -f
                         if you want to abort the operation immediately
                         instead of keep running until data is in sync)
...
```

### Loading a driver

To load the driver we built earlier, copy its `.ko` file into the guest filesystem and add an `insmod` command to the startup script.
```shell
chown -R root:root /
chmod 700 /root
chown -R ctf:ctf /home/ctf

mount -t proc none /proc
mount -t sysfs none /sys
mount -t tmpfs tmpfs /tmp
mkdir /dev/pts
mount -t devpts devpts /dev/pts

echo 1 > /proc/sys/kernel/dmesg_restrict
echo 1 > /proc/sys/kernel/kptr_restrict

insmod /root/a3kmod.ko

echo -e "\nBoot took $(cut -d' ' -f1 /proc/uptime) seconds\n"

cd /root
su root -c sh

poweroff -d 0  -f
```
After the guest boots, `dmesg` confirms that the module loaded.
![](./images/kernel-qemu/2.png)

### Debugging the guest

For convenience in this test VM, we can start the shell as root by changing the corresponding lines in the init script.

```shell
- su ctf -c sh
+ su root -c sh
```


We can also disable address randomization at boot.

```shell
#!/bin/sh
qemu-system-x86_64 \
    -m 128M \
    -kernel ./bzImage \
    -hda  ./rootfs.img \
    -monitor /dev/null \
    -append "root=/dev/sda rw rdinit=/sbin/init console=ttyS0 oops=panic panic=1 loglevel=3 quiet nokaslr" \
    -cpu kvm64,+smep \
    -smp cores=2,threads=1 \
    -nographic \
    -s
```

#### Basic commands

Look up kernel symbols in `/proc/kallsyms`.

```shell
# cat /proc/kallsyms | grep prepare_kernel_cred
ffffffffa66d0b90 T __pfx_prepare_kernel_cred
ffffffffa66d0ba0 T prepare_kernel_cred
ffffffffa8061668 r __ksymtab_prepare_kernel_cred
```
Use `lsmod` to list loaded drivers and their basic details.
```shell
# lsmod
a3kmod 16384 0 - Live 0xffffffffc008f000 (O)
```

The files under `/sys/module` provide more information about each module.
```shell
# cat /sys/module/a3kmod/sections/.text 
0xffffffffc008f000
# cat /sys/module/a3kmod/sections/.data 
0xffffffffc0091038
```

#### Starting a debugging session


QEMU exposes a kernel debugging interface through `-gdb dev`. A common setup listens for a TCP connection. The shorthand `-s` expands to `-gdb tcp::1234`, starting a GDB server on port 1234.

Once the guest is running in debug mode, connect to that server from another terminal.

```shell
gdb -q -ex "target remote localhost:1234"
```

![](./images/kernel-qemu/3.png)

### Debugging with KGDB
Linux also has a built-in debugger, KGDB (Kernel GNU Debugger). Enable `CONFIG_KGDB=y` at build time to include it in the kernel. It supports debugging over a serial connection.

Under QEMU, we can dedicate a serial port such as `ttyS1` to KGDB. Here’s an example startup script.

```shell
#!/bin/sh
qemu-system-x86_64 \
    -m 64M \
    -kernel ./bzImage \
    -initrd  ./rootfs.img \
    -append "root=/dev/ram rw console=ttyS0 kgdboc=ttyS1,115200 oops=panic panic=1 nokaslr" \
    -smp cores=2,threads=1 \
    -display none \
    -serial stdio \
    -serial tcp::4445,server,nowait \
    -cpu kvm64
```

- The kernel arguments `console=ttyS0 kgdboc=ttyS1` reserve `ttyS0` for console output and `ttyS1` for debugging.
- Two `-serial` options create those ports. The first connects to standard input and output, and the second connects to local port 4445.

Inside the guest, run `echo g > /proc/sysrq-trigger` to enter KGDB.

Connect from GDB in another terminal.

```shell
gdb vmlinux
Reading symbols from vmlinux...
(gdb) target remote:4445
Remote debugging using :4445
warning: multi-threaded target stopped without sending a thread-id, using first non-exited thread
[Switching to Thread 4294967294]
kgdb_breakpoint () at kernel/debug/debug_core.c:1092
1092            wmb(); /* Sync point after breakpoint */
(gdb)
```


## References

- https://arttnba3.cn/2021/02/21/OS-0X01-LINUX-KERNEL-PART-II/
- https://arttnba3.cn/2022/07/15/VIRTUALIZATION-0X00-QEMU-PART-I/
- https://www.ibm.com/developerworks/cn/linux/l-busybox/index.html
- https://qemu.readthedocs.io/en/latest/system/qemu-manpage.html
- http://blog.nsfocus.net/gdb-kgdb-debug-application/
- https://zhuanlan.zhihu.com/p/631195884
- https://ctf-wiki.org/pwn/linux/kernel-mode/environment/qemu-emulate/
