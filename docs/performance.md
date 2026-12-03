# Performance of integrity protection

This document compares the cost of subvol-digest with the cost of
dm-integrity (LUKS2 `--integrity`). It explains how the numbers were
measured, how to read them, and what they mean.

For what each solution protects, see "Related work" in the
[README](../README.md).

## Terms

- **LUKS2**: disk encryption. MicroOS uses it for full disk encryption
  (FDE), with aes-xts. It hides the data, but it does not detect a
  change.
- **dm-integrity**: a layer under LUKS2 that stores a tag for each
  sector. With LUKS2 `--integrity`, a changed sector fails to read.
- **HMAC-SHA256**: one way to make the tag. aes-xts encrypts the
  sector, and HMAC-SHA256 makes the tag, with its own key. Two
  algorithms, so the data is processed twice.
- **AEAD (AES-GCM)**: the other way. AES-GCM encrypts and makes the tag
  in one pass. It needs a new random value (IV) for each write, and
  after very many writes with the same key an IV can repeat, which
  breaks GCM. This is one reason why cryptsetup marks it as
  experimental.
- **Journal**: the journal of dm-integrity, not of btrfs. dm-integrity
  writes in place: the data and its tag are in different places, and
  a crash between the two writes makes the sector unreadable. The
  journal avoids this: dm-integrity writes the data and the tag to the
  journal first, then to their place. So it writes the data twice.
  Without the journal, a crash can leave unreadable sectors.
- **btrfs checksum**: btrfs stores a checksum for each data block.
  `crc32c` is the default. subvol-digest needs `sha256` or `blake2`.
  btrfs needs no journal: it is copy-on-write, it never overwrites data
  in place, so a crash leaves the old data or the new data, never a
  mix.

## What costs time

subvol-digest has two costs:

1. The strong checksum of btrfs (`sha256` or `blake2`). btrfs computes
   it on every write, and checks it on every read from the disk. This
   is the cost of the protection while the system runs.
2. The check at boot. The initrd computes the digest of the root
   snapshot. It reads the metadata and the checksums, not the file
   data. For a root snapshot of 738 MB with 20,000 files, it takes
   about 0.5 seconds with a cold cache, and 0.2 seconds with a warm
   one.

dm-integrity has one cost: it writes and checks a tag for every
sector.

## How it was measured

The system:

- A VM with two CPUs (AMD EPYC 7502, Zen 2) and 4 GB of RAM. The CPU
  has AES instructions (AES-NI) and SHA instructions (SHA-NI).
- openSUSE MicroOS, Linux 7.3.6.

Two places for the data:

- **RAM**: a loop device on a file in tmpfs. Only the CPU counts. This
  shows the cost of the computation.
- **Disk**: a second virtual disk of 4 GiB, used directly, with nothing
  under the test. On the host it is a raw, preallocated file on an
  NVMe drive, without host cache (`cache='none'`, `io='native'`). In
  the VM it is a virtio disk with the I/O scheduler `none`. It was
  filled once before the tests, so that every run writes to blocks
  that the host has already allocated.

Each run:

- writes 512 MiB of random data (256 MiB in the tests of each layer
  alone), buffered, with `fsync` at the end, like a file system writes,
- drops the caches, and reads the data back with direct I/O.

Each setup runs five times. The tables show the average. For each
run, the scripts record:

- the speed, in MB/s,
- the CPU time used per GB, in seconds, of all the CPUs and the kernel
  threads (the crypto and checksum work runs in kernel threads),
- the steal time: the time that other VMs took from the CPUs. It was
  at most 0.2%, so the host did not disturb the tests.

The scripts are in [`bench/`](../bench/). They take a directory (for a
loop device on a file) or an empty block device:

```bash
RUNS=5 bench/stack-bench.sh /dev/vdb          # complete stacks (ALL DATA ON /dev/vdb IS LOST)
RUNS=5 bench/integrity-bench.sh /dev/vdb      # LUKS2 and dm-integrity alone
RUNS=5 bench/btrfs-csum-bench.sh /dev/vdb     # btrfs checksums alone
RUNS=5 bench/stack-bench.sh /run/bench        # a tmpfs directory: the CPU cost
```

## How to read the tables

Each setup is compared with a base. The tables say how many times
slower each setup is. "1×" means as fast as the base. "2×" means that
it takes 2 times longer: the speed is half.

The speed depends on the disk. The CPU time per GB does not: it is the
same work on a fast or a slow disk. On a slow disk, the CPU waits for
the disk, and the speed hides the cost. The CPU time per GB still shows
it.

## Results: complete stacks

These are the stacks that a system really uses: btrfs, with a file,
on top of LUKS2. The base is MicroOS with FDE today: btrfs `crc32c` on
LUKS2.

### Speed

| Stack | Write RAM | Write disk | Read RAM | Read disk |
|---|---|---|---|---|
| btrfs `crc32c`, no LUKS2 | 1.4× faster | 1× | 3.1× faster | 1.6× faster |
| **btrfs `crc32c` / LUKS2 (base)** | 1× | 1× | 1× | 1× |
| btrfs `sha256` / LUKS2 (subvol-digest) | 1.4× slower | 1.3× slower | 2.1× slower | 1.3× slower |
| btrfs `blake2` / LUKS2 | 2.1× slower | 1.7× slower | 3.5× slower | 1.6× slower |
| btrfs `crc32c` / LUKS2 + HMAC-SHA256 | 2.9× slower | 2.5× slower | 3.9× slower | 1.7× slower |
| same, no journal | 2.8× slower | 2.5× slower | 4.0× slower | 1.7× slower |
| btrfs `crc32c` / LUKS2 + AEAD | 2.3× slower | 2.1× slower | 1.7× slower | 1.3× slower |
| same, no journal | 1.6× slower | 1.5× slower | 1.7× slower | 1.1× slower |
| btrfs `sha256` / LUKS2 + AEAD, no journal (both) | 2.0× slower | 1.9× slower | 2.7× slower | 1.5× slower |

### CPU time per GB, on disk

| Stack | Write | Read |
|---|---|---|
| btrfs `crc32c`, no LUKS2 | 0.60 s | 0.34 s |
| **btrfs `crc32c` / LUKS2 (base)** | 0.99 s | 0.59 s |
| btrfs `sha256` / LUKS2 (subvol-digest) | 1.48 s (1.5×) | 1.10 s (1.9×) |
| btrfs `blake2` / LUKS2 | 2.17 s (2.2×) | 1.61 s (2.7×) |
| btrfs `crc32c` / LUKS2 + HMAC-SHA256 | 3.29 s (3.3×) | 1.74 s (2.9×) |
| same, no journal | 3.30 s (3.3×) | 1.72 s (2.9×) |
| btrfs `crc32c` / LUKS2 + AEAD | 2.50 s (2.5×) | 1.15 s (1.9×) |
| same, no journal | 1.82 s (1.8×) | 0.94 s (1.6×) |
| btrfs `sha256` / LUKS2 + AEAD, no journal (both) | 2.34 s (2.4×) | 1.51 s (2.6×) |

### The measured values

Speed in MB/s, average of five runs, with the lowest and the highest
run. CPU in seconds per GB.

| Stack | Write RAM | Write disk | Read RAM | Read disk |
|---|---|---|---|---|
| btrfs `crc32c`, no LUKS2 | 2045 (1809-2176) | 1317 (1224-1480) | 5032 (4146-5335) | 930 (865-1025) |
| btrfs `crc32c` / LUKS2 | 1436 (1380-1496) | 1364 (1244-1414) | 1642 (1617-1658) | 592 (496-676) |
| btrfs `sha256` / LUKS2 | 1000 (963-1046) | 1027 (994-1059) | 796 (767-829) | 451 (365-527) |
| btrfs `blake2` / LUKS2 | 673 (662-692) | 804 (769-832) | 465 (448-479) | 364 (347-372) |
| btrfs `crc32c` / LUKS2 + HMAC-SHA256 | 501 (474-539) | 547 (520-573) | 417 (389-442) | 349 (346-351) |
| same, no journal | 504 (473-548) | 555 (530-575) | 412 (409-418) | 349 (346-354) |
| btrfs `crc32c` / LUKS2 + AEAD | 629 (614-656) | 642 (603-683) | 972 (910-1050) | 457 (439-492) |
| same, no journal | 919 (874-959) | 933 (908-954) | 951 (895-1043) | 517 (464-621) |
| btrfs `sha256` / LUKS2 + AEAD, no journal | 705 (693-719) | 733 (673-764) | 605 (580-629) | 388 (332-406) |

## Results: each layer alone

These tests measure one layer, without the others. They help to see
where the cost comes from.

LUKS2 and dm-integrity, on the device, without a file system. The base
is LUKS2 without integrity:

| Setup | Write RAM | Write disk | Read RAM | Read disk | CPU write disk | CPU read disk |
|---|---|---|---|---|---|---|
| LUKS2 aes-xts (base) | 1× | 1× | 1× | 1× | 2.44 s | 0.59 s |
| LUKS2 + HMAC-SHA256 | 2.3× slower | 2.0× slower | 4.0× slower | 1.7× slower | 5.10 s | 1.86 s |
| same, no journal | 2.3× slower | 1.7× slower | 4.0× slower | 1.7× slower | 4.27 s | 1.84 s |
| LUKS2 + AEAD | 2.0× slower | 1.4× slower | 1.6× slower | 1.1× slower | 3.58 s | 0.75 s |
| same, no journal | 1.7× slower | 1.2× slower | 1.6× slower | 1.1× slower | 3.17 s | 0.72 s |

btrfs alone, without LUKS2. The base is btrfs `crc32c`:

| Checksum | Write RAM | Write disk | Read RAM | Read disk | CPU write disk | CPU read disk |
|---|---|---|---|---|---|---|
| `crc32c` (base) | 1× | 1× | 1× | 1× | 0.60 s | 0.26 s |
| `xxhash` | 1.3× faster | 1× | 1.1× slower | 1× | 0.54 s | 0.25 s |
| `sha256` | 1.6× slower | 1× | 3.6× slower | 1.7× slower | 1.02 s | 0.91 s |
| `blake2` | 2.6× slower | 1.3× slower | 7.1× slower | 2.0× slower | 1.66 s | 1.13 s |

The measured speeds, in MB/s:

| Setup | Write RAM | Write disk | Read RAM | Read disk |
|---|---|---|---|---|
| No encryption | 1733 | 1109 | 7734 | 1174 |
| LUKS2 aes-xts | 867 | 700 | 1821 | 656 |
| LUKS2 + HMAC-SHA256 | 372 | 349 | 456 | 382 |
| same, no journal | 385 | 417 | 455 | 386 |
| LUKS2 + AEAD | 434 | 494 | 1114 | 608 |
| same, no journal | 524 | 565 | 1143 | 618 |
| btrfs `crc32c` | 2050 | 1303 | 4277 | 853 |
| btrfs `xxhash` | 2631 | 1318 | 4030 | 870 |
| btrfs `sha256` | 1274 | 1370 | 1186 | 488 |
| btrfs `blake2` | 795 | 971 | 599 | 430 |

## What the numbers mean

### LUKS2 is the first cost

LUKS2 alone makes btrfs reads from the disk 1.6 times slower, and 3
times slower in RAM. Writes to this disk are not slower: the disk is
the limit. But the CPU time per GB grows from 0.60 to 0.99 seconds. A
system with FDE already pays this. The tables of the complete stacks
start from this point.

### The cost of subvol-digest is moderate

On top of LUKS2, btrfs `sha256` writes and reads 1.3 times slower from
the disk than btrfs `crc32c`. It uses 1.5 times the CPU time to write,
and 1.9 times to read.

On a real system, the read cost is even smaller:

- btrfs checks the checksum only when it reads from the disk. A file
  in the page cache costs nothing extra, and most reads come from the
  cache.
- The test reads large files at full speed. A booting or running
  system rarely reads like this for long.

### subvol-digest against dm-integrity

On top of LUKS2, from the disk:

| | Write | Read | CPU write | CPU read |
|---|---|---|---|---|
| subvol-digest (`sha256`) | 1.3× slower | 1.3× slower | 1.5× | 1.9× |
| dm-integrity, HMAC-SHA256 | 2.5× slower | 1.7× slower | 3.3× | 2.9× |
| dm-integrity, AEAD | 2.1× slower | 1.3× slower | 2.5× | 1.9× |
| dm-integrity, AEAD, no journal | 1.5× slower | 1.1× slower | 1.8× | 1.6× |

- subvol-digest writes faster than every dm-integrity setup.
- dm-integrity with AEAD reads as fast as subvol-digest, and a bit
  faster without the journal, because AES-GCM uses the AES
  instructions.
- dm-integrity with HMAC-SHA256 is the slowest, and uses the most CPU.

dm-integrity also has no single value to measure, and it does not
detect replay. See "Related work" in the README.

### The journal of dm-integrity costs writes

With the journal, dm-integrity writes the data twice. The complete
stack with AEAD writes 642 MB/s with the journal, and 933 MB/s without
it. With HMAC-SHA256 the journal makes no difference: the HMAC is the
limit.

Without the journal, a crash can leave sectors that fail to read.

### Both together

subvol-digest and LUKS2 `--integrity` can be used together: btrfs
`sha256` on LUKS2 with AEAD, without journal. From the disk, this
writes 1.9 times slower and reads 1.5 times slower than MicroOS with
FDE today.

### Use `sha256` on CPUs with SHA instructions

With SHA instructions, `sha256` is faster than `blake2`, and it uses
less CPU: on LUKS2, `sha256` uses 1.10 seconds per GB to read, and
`blake2` 1.61 seconds.

Intel has SHA instructions since Ice Lake, and AMD since Zen. Check
with:

```bash
grep -w sha_ni /proc/cpuinfo
```

On CPUs without SHA instructions, SHA-256 runs in software, and it is
much slower. A first test on such a CPU (Intel Skylake, one CPU) gave
`blake2` about twice the speed of `sha256`. On these CPUs, use
`blake2`.

Do not use `xxhash` or `crc32c` to go faster. They are fast, but they
are not cryptographic: an attacker can change a block and keep the
same checksum. Then the digest does not change, and the data is not
protected. This is why subvol-digest refuses them (see
`--allow-weak-csum` in the README).

## The cost of the guard

The guard adds a check to some file operations. It was measured on a
VM with one CPU (Intel Skylake), with
[`bench/hook-bench.py`](../bench/hook-bench.py): 200,000 `stat()` of a
file in a deep path, 20,000 files created, written and removed, and
100,000 open, read and close of a file. Each workload runs five times,
and the test was repeated four times, in turns. The tables show the
median.

The guard uses BPF LSM programs attached to the root cgroup
(`BPF_LSM_CGROUP`), so that root cannot remove it. The kernel allows only
10 hooks for these programs, so the guard checks write permission
(`inode_permission`) instead of a hook for each operation. The kernel
asks for this permission for every part of every path, also to read.

The cost of one empty `inode_permission` program, in the two ways to
attach it:

| | `stat()` | Create and remove | Open and read |
|---|---|---|---|
| Classic BPF LSM program | 1.1× slower | 1.0× | 1.1× slower |
| BPF LSM program on a cgroup | 1.2× slower | 1.0× | 1.1× slower |

The guard itself costs about the same as the empty program on a
cgroup: its checks stop early for a read. A loop of `stat()` on a deep
path is the worst case. Real tools ask for fewer permissions: `find
/usr` (22,618 entries) is about 1% slower.

Half of the cost comes from the `inode_permission` hook itself, and
half from running it for a cgroup. If the kernel allowed more hooks
(`CGROUP_LSM_NUM`, today 10), the guard could use a hook for each
operation again, and avoid `inode_permission`.

## Limits of these measurements

- A VM with two CPUs. The disk is a file on the NVMe drive of the
  host, behind QEMU.
- Some runs vary: for example, the reads of the base go from 496 to
  676 MB/s. A difference smaller than this is not reliable.
- Only sequential `dd`. Real workloads mix small reads and writes.
- The numbers are a hint of the ratio, not a precise value.

## Notes on the setup

The cryptsetup of the test system refused all the AEAD ciphers
(`Cipher aes-gcm-random (key size 256 bits) is not available`).
cryptsetup checks the cipher with the kernel user space crypto API
(AF_ALG). On Linux 7.3.6 AF_ALG cannot open any AEAD (error ENOENT),
even with the module `algif_aead` loaded. dm-crypt uses the crypto API
inside the kernel, so the AEAD device works. The scripts build it with
`dmsetup`: dm-integrity with tags of 28 bytes, and dm-crypt with
`capi:gcm(aes)-random` on top. This is the same stack that LUKS2
`--integrity aead` creates.
