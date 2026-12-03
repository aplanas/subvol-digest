# subvol-digest on a system

This document explains how subvol-digest protects the snapshots of a
transactional system, for example openSUSE MicroOS. It explains what
each part does, how to use it, and how to manage the system.

## What it does

A transactional system installs updates in a new btrfs snapshot. The
snapshot becomes read-only, and the system boots it.

subvol-digest makes sure that the snapshot that boots is the one that
the update created:

1. When the update ends, a snapper plugin computes the digest of the
   new snapshot.
2. The boot loader tool adds the digest to the kernel command line of
   the boot entry.
3. At boot, the initrd computes the digest again. If it is different,
   the system shows a message and powers off.
4. After the boot, the guard refuses changes to the snapshots.

The kernel command line is measured into the TPM. With full disk
encryption (FDE), the TPM only unlocks the disk with the expected
command line. So the expected digest cannot change without the TPM
noticing.

## Threat model

subvol-digest protects against:

- Changes to a snapshot after its transaction, made at runtime by root
  or by a program running as root. The guard refuses them, and the
  next boot check finds them.
- Changes made offline, with access to the disk. The boot check finds
  them. With FDE, the attacker cannot even write valid data.

subvol-digest trusts:

- The system during an update. The snapper plugin computes the digest
  of the new snapshot. If root is compromised at that time, it can
  change the snapshot first. The digest then records the changed
  snapshot.
- The kernel. A compromised kernel can remove the guard and change the
  snapshots. The boot check finds the change at the next boot.
- The boot chain: FDE with a TPM, or Secure Boot with a UKI. Without
  them, an attacker can change the expected digest or the initrd.

The boot check runs once. After the boot, btrfs checks the file data
against the checksums on every read, but nothing checks the metadata
again. The guard and `bdev_allow_write_mounted=0` stop the writes that
could change it.

## Requirements

- The root file system is btrfs, with a strong checksum: `sha256` or
  `blake2`. With `crc32c` the plugin writes no digest, and the system
  works as before, without protection.
- The system uses snapper and transactional-update, and `/etc` is a
  subvolume of its own (as in MicroOS).
- The boot loader tool reads `kernel/cmdline.d` (sdbootutil does).
- Full disk encryption with a TPM, or Secure Boot with a UKI. Without
  them, an attacker can change the boot entry and the initrd.
- The SELinux policy of the snapper plugin (see "Limits").
- For the guard: Linux 6.0 or later with BPF LSM (`CONFIG_BPF_LSM`, and
  `bpf` in the `lsm=` list), and cgroup v2. Linux 6.17 or later also
  covers the `file_setattr()` system call.

## Packages

| Package | What it does |
|---|---|
| `subvol-digest` | The `subvol-digest` tool. |
| `subvol-digest-snapper` | The snapper plugin. It writes the digest of each new snapshot, and checks the base snapshot of each transaction. |
| `subvol-digest-dracut` | The check in the initrd. It also measures the digests into the TPM (NvPCR `subvol`). |
| `subvol-guard` | The guard, and its initrd module. It does nothing alone. |
| `subvol-guard-snapshots` | Turns on the guard at the `snapshots` level. |
| `subvol-guard-devices` | Turns on the guard at the `devices` level. |

On a transactional system, `subvol-digest` installs the snapper plugin
and the initrd check too.

Install one of `subvol-guard-snapshots` or `subvol-guard-devices` to
turn on the guard. You cannot install both.

## How it works

### The digest of a snapshot

The digest is a SHA-256 value. It covers every file, directory and
attribute of the snapshot. See the main [README](../README.md).

### When a transaction starts

The snapper plugin checks the base snapshot of the transaction. If the
base was modified, the transaction stops. This way a change is not
copied into the new snapshot.

The expected digest of the booted snapshot comes from the kernel
command line. The expected digest of another snapshot comes from its
drop-in.

### When a transaction ends

The snapshot becomes read-only. Then the snapper plugin writes its
digest in this file, in the `/etc` of the snapshot:

```
/etc/kernel/cmdline.d/90-subvol-digest.conf
```

The file has two lines, for example:

```
subvol.digest=7a55911ae486...
subvol.digest.etc=d831415f2892...
```

`subvol.digest` is the digest of the snapshot. `subvol.digest.etc` is
the digest of the `/etc` of the transaction. It leaves out
`/etc/kernel/cmdline.d`, where this file is.

Each snapshot has its own file. A rollback keeps it.

sdbootutil adds the line to the boot entry of the snapshot.

### At boot

The initrd computes the digest of the root snapshot. If it is not the
value of `subvol.digest=`, the system shows a message, waits 10
seconds, and powers off.

The initrd also measures the digest of the snapshot, and of its `/etc`,
into the TPM. This is a record for remote attestation.

On the first boot of a snapshot, the initrd measures `/etc` before the
`/etc` of the parent is merged. So the value can be compared with
`subvol.digest.etc`. The initrd logs both values, but it does not stop
the boot: `/etc` changes after the first boot, and the initrd cannot
know for sure that this is the first boot.

### After the boot: the guard

The guard is a set of BPF programs in the kernel. The initrd loads
them before switch-root, and attaches them to the root cgroup, so they
run for every process. They stay active until the next boot.

It refuses changes to:

- the booted snapshot,
- the snapshots older than the booted one,
- the `/etc` of the older snapshots.

The snapshots newer than the booted one are not protected: a
transaction writes them. The `/etc` of the booted snapshot is not
protected: it is the `/etc` of the running system.

Nobody can remove the guard until the next boot, not even root. The
programs stay attached to the root cgroup without any process, file or
mount that root could remove, and the guard refuses the only command
that detaches them (`BPF_PROG_DETACH`). It also refuses to attach other
programs of the same kind, and to load programs that replace the code
of other programs.

The guard still lets snapper delete old snapshots. To delete the `/etc`
of an old snapshot, btrfs asks for write permission on the snapshot.
The guard gives it only inside that delete command, and only for that
directory.

## Guard levels

The level comes from the kernel command line:

| Option | What the guard protects |
|---|---|
| `subvol-guard=snapshots` | The snapshots and their `/etc`. |
| `subvol-guard=devices` | The same, and the block devices under the root file system. |
| `subvol-guard=off` | Nothing. The guard does not start. |

Without the option, the guard does not start. If the command line has
the option more than once, the last one wins.

The package `subvol-guard-snapshots` adds the option with the file
`/usr/lib/kernel/cmdline.d/91-subvol-guard-snapshots.conf`, and
`subvol-guard-devices` with
`/usr/lib/kernel/cmdline.d/91-subvol-guard-devices.conf`.

Use `snapshots` on most systems. With `devices`, these tools stop
working:

- `sdbootutil enroll` and other changes of the LUKS header,
- tools that resize, repartition or encrypt the root disk.

Use `devices` only if nothing changes the disk.

## Recommended kernel options

Add these options to the kernel command line:

```
lockdown=integrity bdev_allow_write_mounted=0
```

- `lockdown=integrity` stops kernel modules, kexec and `/dev/mem` from
  changing the kernel, and so from removing the guard. Secure Boot
  turns it on by default.
- `bdev_allow_write_mounted=0` refuses writes to the block device of a
  mounted file system. LUKS header changes still work.

Do not use `lockdown=confidentiality`: the guard does not work with it.

To add them, create a drop-in:

```bash
echo "lockdown=integrity bdev_allow_write_mounted=0" > /etc/kernel/cmdline.d/92-hardening.conf
sdbootutil update-all-entries
```

## Optional: integrity under LUKS2

LUKS2 can store a tag for each sector (`cryptsetup luksFormat
--integrity`). With a key (AEAD or HMAC), a sector that was not written
by the kernel fails to read.

This does not replace subvol-digest. Root can still change a snapshot
through the file system, and the new sectors get valid tags. There is
also no single value to check at boot, and an old valid sector written
back is not detected.

But it closes gaps of subvol-digest:

| Gap | With integrity under LUKS2 |
|---|---|
| With the `snapshots` level, root can write to the LUKS partition | Every changed sector fails to read |
| After the boot, nothing checks the metadata again | Every block read from the disk is checked |
| An offline change is found only at the next boot | It is found on the first read |

The cost, compared with LUKS2 alone: writes are 1.9 times slower and
reads 1.5 times slower (see [performance.md](performance.md)).

Limits:

- The integrity is chosen when the disk is formatted. An existing disk
  cannot be converted.
- cryptsetup marks the AEAD modes as experimental.
- AES-GCM uses a random value for each write, and after very many
  writes with the same key a value can repeat.
- Without the journal of dm-integrity, a crash can leave sectors that
  fail to read. With it, writes are slower.
- The installer and `sdbootutil enroll` are not tested with it.

## Disk layouts

The snapshot protection works with any disk layout.

The `devices` level protects all the devices under the root file
system:

- all the devices of a btrfs file system (btrfs RAID too),
- the devices under them: LUKS, LVM, MD RAID, multipath.

## Managing the system

### Updates

Updates work as before. Each new snapshot gets its own digest.

### Rollback

A rollback works. The snapshot of the rollback keeps the digest of its
own transaction. Its `/etc` becomes the `/etc` of the running system
when it boots.

### Delete snapshots

snapper can delete old snapshots. The guard lets an old snapshot
become writable, but its files cannot change.

### Change the guard level

Create a drop-in in `/etc` with a higher number than the one of the
package. sdbootutil adds the drop-ins sorted by name, so this option
comes last, and the last one wins:

```bash
echo "subvol-guard=snapshots" > /etc/kernel/cmdline.d/99-subvol-guard.conf
sdbootutil update-all-entries
reboot
```

To go back to the level of the package, remove the file, run
`sdbootutil update-all-entries`, and reboot.

### Enroll, repartition, resize or encrypt with the `devices` level

These tools need to write to the disk. Change the level to `snapshots`
(see above), reboot, use the tool, and change the level back.

### Boot once without the guard

Edit the boot entry in the boot menu, and change the option to
`subvol-guard=off`.

The command line is measured, so the TPM does not unlock the disk. You
need the passphrase or the recovery key. With Secure Boot and a UKI,
the command line cannot be edited.

### Update the guard

A new version of the guard is active after the next boot. The update
rebuilds the initrd, where the guard starts. The running guard cannot
be removed or replaced.

### When the boot check fails

The system shows this message, and powers off after 10 seconds:

```
The root subvolume was modified: its digest is not <expected>.
```

This means that the snapshot changed after its transaction. To
recover:

1. Start the system, and choose an older snapshot in the boot menu.
   The TPM unlocks the disk only for the snapshots in the predictions
   (the default and the last working ones). For an older snapshot you
   may need the passphrase or the recovery key.
2. Make it the default: `transactional-update rollback <number>`.
3. Find out what changed the snapshot. Then delete it:
   `snapper delete <number>`.

### Logs

| What | Where |
|---|---|
| The check in the initrd | `journalctl -b -u subvol-digest-check` |
| The guard | `journalctl -b -u subvol-guard` |
| The snapper plugin | `/var/log/snapper.log` |

## Limits

- The `/etc` of the booted snapshot is not protected, because the
  running system writes it. The initrd measures it into the TPM.
- The `/etc` of a new snapshot is only recorded, not checked: the
  initrd cannot know for sure that a boot is the first boot of a
  snapshot.
- The SELinux policy of the snapper plugin must be in the base policy
  of the distribution. Until then, load it by hand on test systems:
  `semodule -i subvol_digest.pp`.
- An update of `selinux-policy` asks for a relabel at the next boot,
  and the relabel changes the snapshot after its digest. The fix
  relabels the snapshot inside the transaction (see `TODO.md`). Until
  it is in the distribution, the second boot after a policy update
  powers off.
- `transactional-update initrd` writes the boot entry before the
  snapshot is read-only. That entry has no digest, so the snapshot
  boots without the check.
- Without FDE and without Secure Boot, an attacker with access to the
  disk can change the boot entry and the initrd.
- With the `snapshots` level, root can write to the LUKS partition.
  Without the volume key the data is garbage, and btrfs refuses to read
  it.
- The kernel allows only 10 different hooks for all the BPF LSM
  programs attached to cgroups (`BPF_LSM_CGROUP`), and the guard uses
  all of them. While it runs, no other program of this kind can be
  attached, and nobody can load `BPF_PROG_TYPE_EXT` programs.
- To fit in 10 hooks, the guard checks write permission
  (`inode_permission`). The kernel asks it for every part of every path,
  so path lookups get slower: about 20% in a loop of `stat()` on a deep
  path, and about 1% for `find /usr`. See
  [performance.md](performance.md).
- Root can use a protected file as the destination of a dedupe
  (`FIDEDUPERANGE`). The data cannot change (dedupe only shares the
  same data), but the extents can, and then the next boot check fails.
- The `devices` level does not cover the SCSI and NVMe character
  devices (`/dev/sg*`, `/dev/ng*`), that can also write to a disk.
