# subvol-digest

`subvol-digest` prints one SHA-256 value for a btrfs subvolume.

The value changes when any file, directory or attribute in the
subvolume changes. It works like the root hash of dm-verity, but for a
btrfs subvolume, for example a snapper snapshot.

This is a prototype.

## Why

We want to measure the root filesystem into a TPM PCR. For that we
need one value that identifies the whole snapshot.

dm-verity gives this value for a block device. btrfs has no such value:
its tree is not a Merkle tree. This tool builds the value.

## How it works

1. The tool reads every item of the subvolume tree, in order.
2. It removes the fields that change without a change in the content:
   generations, transaction ids, disk addresses and access times.
3. For each file extent, it reads the data checksums that btrfs keeps
   in the checksum tree.
4. It hashes all of this with SHA-256.

The tool does not read the file data. It trusts the btrfs checksums:

- The digest protects the checksums.
- btrfs checks the data against the checksums on every read. If the
  data is wrong, the read fails with EIO.

This is why the tool is fast.

## On a system

To protect the snapshots of a transactional system (for example
openSUSE MicroOS) with a check at boot and a guard at runtime, see
[docs/system.md](docs/system.md).

## Requirements

- The filesystem must use a strong checksum: `sha256` or `blake2`.
  See [Use a strong checksum](#use-a-strong-checksum).
- The default checksum, `crc32c`, is not enough. A person can change
  the data and fix the crc32c. The tool refuses it, unless you use
  `--allow-weak-csum`.
- The tool needs root, because it uses the btrfs tree search ioctl.

## Use a strong checksum

You choose the checksum when you create the filesystem.

### Check the current checksum

```bash
sudo btrfs inspect-internal dump-super /dev/sdX | grep csum_type
```

The output shows `crc32c`, `xxhash64`, `sha256` or `blake2`.

### Create a new filesystem

```bash
sudo mkfs.btrfs --csum sha256 /dev/sdX
```

You can also use `--csum blake2`. It is faster on CPUs without SHA
instructions.

### Migrate an existing filesystem

There are two ways. Make a backup first.

**Option 1: convert in place (experimental)**

`btrfstune` can change the checksum of an unmounted filesystem:

```bash
sudo btrfstune --csum sha256 /dev/sdX
```

This option is experimental. It exists only when btrfs-progs is built
with `--enable-experimental`. The openSUSE package does not have it.
btrfs-progs 7.1 rewrote the conversion, and it now converts all the
metadata and data, but the option is still experimental.

For a root filesystem, run it from a rescue system, because the
filesystem must be unmounted.

**Option 2: copy to a new filesystem**

This way uses only stable tools. You need a second disk or partition.

1. Create the new filesystem:

   ```bash
   sudo mkfs.btrfs --csum sha256 /dev/sdY
   sudo mount /dev/sdY /mnt/new
   ```

2. Copy each read-only snapshot with `btrfs send` and `btrfs receive`.
   The new filesystem computes new checksums for all the data.

   ```bash
   sudo btrfs send /.snapshots/1/snapshot | sudo btrfs receive /mnt/new
   ```

   For the next snapshots, use `-p` with the previous snapshot. Then
   the snapshots share data, like before:

   ```bash
   sudo btrfs send -p /.snapshots/1/snapshot /.snapshots/2/snapshot \
       | sudo btrfs receive /mnt/new
   ```

3. For a root filesystem, update the system to use the new one:

   - the filesystem UUID in `/etc/fstab`,
   - the default subvolume (`btrfs subvolume set-default`),
   - the boot loader entries and the kernel command line.

The new filesystem has new subvolume ids. A tool that stores subvolume
ids (for example snapper) needs a check after the copy.

## Build

```bash
cargo build --release
```

The binary is `target/release/subvol-digest`.

## Usage

```bash
subvol-digest [OPTIONS] <PATH>
```

`PATH` must be the root directory of a subvolume.

Example:

```bash
sudo subvol-digest /.snapshots/42/snapshot
```

Options:

| Option              | Meaning                                                    |
|---------------------|------------------------------------------------------------|
| `--allow-weak-csum` | Accept `crc32c` or `xxhash64`. The file data is not protected. |
| `--allow-uncovered` | Accept files without checksums (`nodatasum`, `nodatacow`). |
| `--window <KiB>`    | How much checksum data to read ahead. Default: 1024.       |
| `-v`, `--verbose`   | Print statistics.                                          |
| `--exclude <DIR>`   | Leave a directory, and everything in it, out of the digest. The path is relative to the root of the subvolume. |

The tool exits with an error when:

- the path is not the root of a subvolume,
- the checksum is weak and `--allow-weak-csum` is not set,
- some file data has no checksum and `--allow-uncovered` is not set.

Use a read-only subvolume. If the subvolume is writable, the tool
prints a warning: the digest is valid only until the next change.

## What changes the digest

The digest changes when you:

- change one byte of a file,
- change the mode, owner, mtime or an xattr,
- rename, delete, link or reflink a file,
- create a symlink,
- change a file and change it back, even with the clock set back.

The digest does not change when you:

- run `btrfs balance`,
- take a snapshot of the subvolume (read-only or read-write).

Note: if you write a byte with the same value, the digest also
changes. btrfs splits the extent, so the metadata is different.

## Performance

Measured on a test machine, with a root snapshot of 738 MB and 20,000
files:

| Cache | Time   |
|-------|--------|
| Cold  | 0.51 s |
| Warm  | 0.20 s |

Most of the time is spent in SHA-256 and in reading the tree.

A strong checksum also makes btrfs slower while the system runs. See
[docs/performance.md](docs/performance.md), with a comparison with
dm-integrity.

## Limits

- Most systems use `crc32c` today, so they need a new filesystem to
  use this tool.
- The tool checks the subvolume once. It does not check each read.
  For that, see composefs (fs-verity and EROFS).

## Related work

### Authenticated btrfs

In 2019 and 2020 Johannes Thumshirn proposed authenticated btrfs. It
was not merged.

- [RFC](https://lore.kernel.org/linux-btrfs/20191015121405.19066-1-jthumshirn@suse.de/) (October 2019)
- [v2](https://www.spinics.net/lists/linux-btrfs/msg101092.html) and
  [v3](https://patchwork.kernel.org/project/linux-btrfs/patch/20200514092415.5389-3-jth@kernel.org/) (2020)
- [LWN article](https://lwn.net/Articles/818842/)

The idea is close to this tool: btrfs already has a checksum for each
metadata block and each data block, so make these checksums strong.
The series adds a keyed checksum, HMAC(SHA-256). Without the key,
nobody can write a valid checksum.

The differences:

| | Authenticated btrfs | subvol-digest |
|---|---|---|
| Checksum | HMAC(SHA-256), with a secret key | SHA-256 or BLAKE2, no key |
| Where is the trust | The key, on the running system | The expected digest, in the boot entry (measured into the TPM, or signed in a UKI) |
| When it checks | Every read, in the kernel | Once, at boot. Then btrfs checks the data against the checksums on every read |
| One value for the whole tree | No | Yes: it can be measured and attested |
| Scope | The whole file system | One subvolume |
| Kernel change | Yes | No |

Both need a new file system: the checksum is chosen at `mkfs` time.

### dm-verity and dm-integrity

The device mapper has two integrity targets:

- dm-verity: a Merkle tree for a read-only block device. It has one
  root hash, like this tool, and it checks every read. It needs a
  read-only image, so it does not fit btrfs snapshots: all the
  snapshots share one device, and the device changes.
- dm-integrity: a tag for each sector of a read-write device, usually
  with LUKS2 `--integrity`. With a key (HMAC or AEAD) it checks every
  read, like authenticated btrfs. It has no single value, and it does
  not detect an old valid sector written again (replay).

| | dm-verity | dm-integrity with a key | subvol-digest |
|---|---|---|---|
| Writable | No | Yes | The snapshots are read-only |
| One value | Yes | No | Yes |
| When it checks | Every read | Every read | At boot. Then btrfs checks the data on every read |
| A raw write at runtime | Found on the next read | Found on the next read | Found at the next boot |
| Replay of old data | Found | Not found | Found at the next boot |
| Key on the system | No | Yes | No |

dm-integrity with a key and subvol-digest can work together: LUKS2
with `--integrity` finds a raw write at runtime, and subvol-digest
gives one value for each snapshot.

For the cost of each one, see [docs/performance.md](docs/performance.md).

### Other

- fs-verity: a Merkle tree for one file. btrfs supports it.
- composefs: fs-verity and EROFS. It checks each read.

## Source

| File           | Content                                     |
|----------------|---------------------------------------------|
| `src/main.rs`  | Command line and checks                     |
| `src/btrfs.rs` | btrfs ioctls and on-disk structures         |
| `src/digest.rs`| Tree walk and hashing                       |
