# Known-state Linux samples

Two kinds: volumes (ext4, ext3, ext2, XFS, Btrfs and LUKS) and a memory
image. As with the Windows ones ([README.md](README.md)), the reference is
the machine itself, not another tool.

Both scripts run as root on a throwaway virtual machine. Ours is Debian 13
from its published cloud image, with 1 GB of memory for the memory image.

    apt install e2fsprogs xfsprogs btrfs-progs cryptsetup acl attr zip \
        build-essential linux-headers-amd64 git

## Volumes

    python3 linux_filesystems.py /root/out

It works on image files through loop devices and touches no disk. It takes
about three minutes. `tests/crosscheck_knownlinux.py` compares Strata with
the result, and its opening comment says what is checked. The volumes cover
long, Unicode and invalid names, times from 1901 to 2300, holes and
preallocated space, links, devices, owners above 65,535, extended
attributes, deletions, and a volume that lost power. Thirteen LUKS volumes
cover the key derivations, ciphers and sector sizes cryptsetup makes, three
of which Strata must refuse.

    python3 linux_filesystems.py /root/more --more

makes a second set: XFS version 4, XFS and Btrfs with other block sizes and
options, large folders with 399 deletions, and an XFS and a Btrfs volume that
lost power.

    python3 linux_filesystems.py /root/crashed --crashed

makes a third: seven ext4, XFS and Btrfs volumes that lost power in the middle
of over a thousand changes. One has a small log that was written round several
times.

    python3 linux_filesystems.py /root/folders --folders

makes a fourth: four XFS volumes with small folders, where files are made,
renamed, moved, replaced and deleted in many rounds, each one recorded just
before it goes. One has a log so short that it is written round.

## ZFS pools

    apt install zfs-dkms zfsutils-linux    # from Debian's contrib section
    python3 linux_zfs.py /root/zfs

ZFS is not in Debian's kernel, so the first command compiles it, which takes
some ten minutes on one processor. The script makes seven pools in under
three minutes: one disk with a dataset for each compression and checksum, a
mirror, a pool of the old version 28 on a partition, one whose blocks are in
pieces, one device each of a stripe and of a RAID-Z, and one that lost power.
`tests/crosscheck_knownzfs.py` compares Strata with the result.

    python3 linux_zfs.py /root/zfs-gone --gone

makes three pools with deletions, each recorded first and done at a different
time, with other work after it.

    python3 linux_zfs.py /root/zfs-disks --disks

makes eight pools of several devices, and records which of them each can be
read without.

    python3 linux_zfs.py /root/zfs-locked --locked

makes a pool with a dataset for each cipher and kind of key, and a RAID-Z1
that is encrypted as a whole. The keys are in `ground-truth.json`.

    python3 linux_zfs.py /root/zfs-log --log

makes three pools that stop with their last changes only in the log: one
disk, a RAID-Z1 with a disk for the log, and encrypted datasets. The files are
recorded before the pool stops, and again after Linux has replayed the log on
a copy.

    python3 linux_zfs.py /root/zfs-draid --draid

makes four dRAID pools with one to three parity devices, one with blocks that
are in pieces and one where the spare space on all the disks took the place of
a disk that failed.

### From FreeBSD

    /usr/libexec/flua freebsd_zfs.lua /root/out

needs nothing but FreeBSD itself: ours is 15.1 from its published cloud image,
with 1 GB of memory. It makes four pools in a minute: one with FreeBSD's own
defaults, one in a partition after swap space as an installer or a file server
makes it, a RAID-Z2, and one that stops with its last changes only in the log.
The files have what only FreeBSD writes: its access lists, file flags,
attributes of the system namespace, and a time of creation that moves back
when a file is given an earlier time.

### From a NAS

    python3 truenas_zfs.py make /root/state.json sdb sdc sdd sde sdf

on TrueNAS (ours is 27.0.1, with 5 GB of memory and five empty disks of 4 GB)
makes a RAID-Z1 with a Windows share and an encrypted mirror, through the
service that its web pages use. The evidence is the disks as they are when
the machine has been shut down, with the pools still in use. Copy them, then
start the machine without them, attach them, and

    python3 truenas_zfs.py record /root/state.json /root/out

opens the pools without writing to them and records what is there. Add the
names of the images and their SHA-256 to `ground-truth.json`.

## Memory

Build [LiME](https://github.com/504ensicsLabs/LiME) for the running kernel
(ours is commit 7511bffe) and give the script the module:

    make -C LiME/src
    python3 linux_memory.py LiME/src/lime-$(uname -r).ko /root/out

`tests/crosscheck_knownlinuxmem.py` compares Strata with the result. The
memory image holds everything on the machine, so disconnect its network and
start it afresh first.

Strata does not read Linux page tables, processes, modules or sockets yet.
What it would need to be checked against is in the sample: the process list,
modules and sockets, the helper's memory map with the physical address of
each known page, the symbol table (`kallsyms.txt`) and the kernel's type
information (`vmlinux.btf`).

## Handing over

Zip what is in each output folder. The samples in use are on the draft
release, with their hashes in `.github/workflows/crosscheck-knownlinux.yml`.

Under VirtualBox on a Windows computer that uses Hyper-V, give the machine
one processor: ours stopped during start-up with two and with four.
