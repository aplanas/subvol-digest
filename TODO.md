# TODO

## Boot check

- [ ] snapper plugin (`snapper/05-subvol-digest.snapper`): on
      `set-read-only-post`, write the digest as a kernel command line
      drop-in, `<snapshot>/etc/kernel/cmdline.d/90-subvol-digest.conf`.
      sdbootutil adds it to the boot entry, without changes in
      sdbootutil (tested on MicroOS, also end to end: a changed
      snapshot shows the message and powers off).
  - The drop-in is unique for each snapshot. A new snapshot gets a
    copy of the `/etc` of its parent, with the drop-in of the parent:
    replace it when the snapshot becomes read-only, remove it when it
    becomes writable again. A rollback keeps it.
  - [x] SELinux policy for the plugin (`selinux/`), tested in
        enforcing mode.
  - [ ] Get it into the openSUSE selinux-policy, next to the
        sdbootutil plugin (local branch `snapper-subvol-digest-plugin`
        in `../selinux-policy`). It must be in the base policy: a
        module installed by the package in a transaction is not loaded
        in the running kernel, so rpm cannot label the plugin, and the
        relabel on the next boot changes the snapshot after its digest.
        Until then, load it by hand on test systems (`semodule -i`).
  - [ ] Refuse to write the digest when the snapshot has
        `etc/selinux/.autorelabel` (until the relabel is done in the
        transaction).

## /etc

- [x] Old `/etc` (snapshots older than the booted one): the guard
      refuses to change its files (`--etc`). It stays a writable
      subvolume, so a rollback works: the `/etc` of the booted snapshot
      is not protected. Tested on MicroOS, also snapshot deletion.
- [x] Measure the `/etc` of the booted snapshot into the NvPCR at every
      boot (no enforcement), before the first boot merge. The last
      record of a snapshot is the state of its `/etc` when it stopped
      being the booted one.
- [x] New `/etc` (not booted yet): recorded, not enforced. The plugin
      writes `subvol.digest.etc` (`--exclude kernel/cmdline.d`) in the
      drop-in, and the initrd measures `/etc` on the first boot, before
      the merge, and logs both values. Tested on MicroOS.
- [ ] Enforce the new `/etc` on the first boot. NvPCRs are cleared on
      each boot (`TPMA_NV_CLEAR_STCLEAR`), so "has this snapshot booted"
      needs a persistent NV index, a log on disk to replay, and an
      extend allowed only in the initrd (so root cannot fake it). Find
      an alternative first.
- [x] Initrd service (`dracut/95subvol-digest`): compute the digest of
      `/sysroot` before switch-root. If it is not the value of
      `subvol.digest=`, stop the boot. Tested on Tumbleweed.
- [x] On failure, show a message and power off, instead of the
      emergency shell (it runs after LUKS is unlocked, and it offers
      Control-D). Tested on Tumbleweed.
- [x] Extend the digest into the NvPCR `subvol` (`nvpcr/subvol.nvpcr`).
      NvPCRs need a measured UKI boot; they do not work with GRUB.
- [ ] Agree on the NV index of `subvol` with systemd upstream (the
      prototype uses 0x1d10280).
- [ ] Pick a better event type than the default `phase`.
- [ ] Build the UKIs in OBS with the subvol-digest package, so the
      initrd has `subvol.nvpcr` and the check.
- [x] Documentation: `docs/system.md`.

## Runtime protection

- [ ] Guard in Rust with libbpf-rs (`guard/`):
  - [x] refuse to clear `ro` on protected snapshots (`--root`,
        `--subvol`),
  - [x] protect the snapshots older than the booted one (`--root`):
        they can become writable (snapper must delete them), but their
        files cannot change,
  - [x] refuse to open the root block devices for writing,
  - [ ] build it in OBS (`BuildRequires: clang libbpf-devel`),
  - [x] load it from the initrd, before switch-root
        (`dracut/96subvol-guard`, `--sysroot`, `--pin`): the pinned
        links stay after switch-root, with no process. Tested on MicroOS,
  - [x] protect itself: the maps are frozen, and it refuses to remove
        or rename its pins, detach or replace a link, and load
        `BPF_PROG_TYPE_EXT` programs. A new version takes effect only
        after a reboot. Tested on MicroOS,
  - [x] allow unmounting its bpffs (0.1.1). 0.1.0 refused every
        unmount of it, so every transaction left its mounts behind
        (tukit bind-mounts /sys), and `umount -l /sys` still removed
        the guard. Refusing only the attacks does not work: switch-root
        clones /sys (new mount ids), and moves and `pivot_root` change
        the tree too,
  - [x] keep the links alive with a protected process (decided not to
        do it, 2026-12-03). A process that holds the link fds can be
        protected from `kill()` and `pidfd_send_signal()` (`task_kill`
        hook, in `check_kill_permission`), from `ptrace`,
        `/proc/<pid>/mem` and `process_vm_writev` (`ptrace_access_check`
        hook, in `mm_access`), and from the OOM killer
        (`oom_score_adj = -1000`). But root can still kill it: write
        its pid to the `cgroup.procs` of any child cgroup (no LSM hook
        when a task changes cgroup), then write `cgroup.kill`.
        `__cgroup_kill()` calls `send_sig()`, without
        `check_kill_permission()`, so the `task_kill` hook is not
        called (checked in Linux 7.3.3). Refusing writes to
        `cgroup.procs` or `cgroup.kill` breaks systemd. So the process
        has the same kind of hole as the bpffs, for more code,
  - [x] attach the programs to the root cgroup (0.2.0):
        `BPF_LSM_CGROUP` programs with `BPF_PROG_ATTACH`, and
        `BPF_F_ALLOW_MULTI`. They stay with no link, pin or process; the
        root cgroup cannot be removed; the `bpf` hook refuses
        `BPF_PROG_DETACH`, and attaching other `BPF_LSM_CGROUP` programs
        (`BPF_PROG_ATTACH`, `BPF_LINK_CREATE`). So root cannot remove the
        guard until the next boot. Tested on MicroOS: loaded in the
        initrd, active after switch-root, detach refused, unmounting
        `/sys/fs/bpf` has no effect, systemd cgroup programs
        (`IPAddressDeny=`, `DeviceAllow=`) still work,
  - [x] fit in 10 hooks: the kernel allows only 10 hooks for all the
        `BPF_LSM_CGROUP` programs (`CGROUP_LSM_NUM`). `inode_permission`
        replaces the hooks for open, create, link, unlink, rmdir and
        rename. Cost: about 1.2× on a loop of `stat()` of a deep path,
        1% on `find /usr` (docs/performance.md),
  - [x] let snapper delete old snapshots: btrfs asks for write
        permission on the parent before it deletes a nested subvolume
        (the `/etc` of an old snapshot). `file_ioctl` gives a grant for
        `BTRFS_IOC_SNAP_DESTROY` on a protected directory, kept in task
        storage, and `inode_permission` accepts it only for that
        directory and only in an ioctl system call. Every ioctl drops
        the grant first. Tested on MicroOS: snapper delete works, a grant
        left by a failed delete cannot be used by `unlinkat()`,
  - [ ] work with `lockdown=confidentiality`. Today the guard needs
        `lockdown=integrity` or less, because it reads kernel memory with
        `bpf_probe_read_kernel()` (`BPF_CORE_READ`, `bpf_core_read`), that
        `confidentiality` refuses. With `integrity`, root can read the
        LUKS volume key from kernel memory (`/proc/kcore`, BPF), and then
        write valid sectors offline, also with LUKS2 `--integrity`. Try
        direct BTF access (`file->f_inode`) instead of the helpers: the
        verifier turns it into checked loads, that lockdown may not
        block. Check also `bpf_probe_read_user()` in the SETFLAGS event,
  - [ ] upstream idea: raise `CGROUP_LSM_NUM`, or make it a config
        option. With more hooks, the guard can drop `inode_permission`
        and most of its cost,
  - [ ] upstream idea: BPF LSM links that cannot be detached until the
        next boot, like lockdown. The cgroup attachment gives this today,
        but only for 10 hooks,
  - [ ] extend the events into the NvPCR.
- [x] Check the digest of the base snapshot when a transaction starts
      (snapper plugin, `create-snapshot-post`). The expected digest of
      the booted snapshot comes from `/proc/cmdline`, the one of another
      snapshot from its drop-in. A modified base stops the transaction.
      Any failure of the check stops it too. Tested on MicroOS.
- [x] Guard levels in the kernel command line: `subvol-guard=snapshots`,
      `devices` or `off` (none: off). The packages
      `subvol-guard-snapshots` and `subvol-guard-devices` add the
      option with a drop-in in `/usr/lib/kernel/cmdline.d/`; a file
      with the same name in `/etc` replaces it. `devices` protects all
      the devices of the root btrfs (btrfs RAID too) and the devices
      under them (LUKS, LVM, MD RAID). Tested on MicroOS.
- [x] Device protection is optional (strict mode): `devices` adds
      `--root-devices`. It refuses LUKS
      header changes (`sdbootutil enroll`), resize and encryption
      tools. The command line is measured: removing it for one boot is
      noticed by the TPM, and with Secure Boot and a UKI it cannot be
      edited. Tested on MicroOS.
- [x] Kernel: `lockdown=integrity` (automatic with Secure Boot) and
      `bdev_allow_write_mounted=0`. Tested on MicroOS: the kernel refuses
      raw writes to the mounted file system device, LUKS header
      changes still work, and the guard (with self-protection) works.
      Do not use `lockdown=confidentiality`: it restricts reading
      kernel memory from BPF, that the guard needs.
- [x] Use the `inode_file_setattr` hook (Linux 6.17). The new
      `file_setattr()` syscall changes the inode flags without the
      chattr ioctls, so the guard does not see it. The program is
      loaded only when the kernel has the hook. Tested on MicroOS.
- [x] Refuse `FS_IOC_ENABLE_VERITY` on protected subvolumes. It works
      on a read-only file descriptor, and changes the inode flags and
      the items of the file. Tested on MicroOS. btrfs already refuses both
      on read-only subvolumes: the gap was in the writable ones.
- [ ] Check the digest again at runtime, for example from a timer.
      Today the metadata is checked only at boot. It costs about 0.2 s
      with a warm cache. On a mismatch, log it and extend the NvPCR.
- [ ] Upstream idea: store the checksum of each child block in its
      parent node. Then the btrfs tree is a Merkle tree, and the kernel
      can check every read against one root value, without a key.
      Authenticated btrfs (see "Related work" in the README) checks
      every read, but needs a key on the running system.
- [ ] `devices` level: protect the SCSI and NVMe character devices of
      the protected disks too (`/dev/sg*`, `/dev/bsg/*`, `/dev/ng*`).
      Find them in sysfs, and check `S_IFCHR` in the BPF program.
- [ ] Integrity under LUKS2 (`--integrity`, see docs/system.md): check
      that the installer and `sdbootutil enroll` work with it.
- [ ] Threat analysis: btrfs `crc32c` on LUKS2 with AEAD, instead of
      btrfs `sha256`. Nobody can forge a sector without the key, so a
      strong btrfs checksum may not be needed, and it is cheaper (1.5×
      write and 1.1× read, against 1.3× and 1.3×). But root can write
      to `/dev/mapper/root` with valid tags, and craft data with the
      same `crc32c`. Check every btrfs ioctl, and the role of
      `bdev_allow_write_mounted=0` and the guard.

## SELinux relabel

Today `98selinux-microos` makes the booted snapshot writable in the
initrd and runs `setfiles` when `/etc/selinux/.autorelabel` exists.
`selinux-policy-targeted` creates this file in every transaction that
updates the policy. This changes the snapshot after the transaction
and after its digest.

Solution: relabel the root of the new snapshot inside the transaction,
before it is read-only. The running kernel may not know the new types
yet, so `setfiles` runs in `setfiles_mac_t` (`mac_admin`) and checks
the labels against the new policy of the snapshot (`-c`). Then the
marker `/etc/selinux/.autorelabel-root-done` tells the initrd to
relabel only the other file systems (`/var`, `/etc`).

Two versions, tested on MicroOS (a `selinux-policy-targeted` update, then
two boots with the same digest):

| Version | Branches |
|---|---|
| In tukit (`finalize`, C++) | transactional-update `fix_selinux` + microos-tools `fix_selinux` |
| tukit plugin in microos-tools | microos-tools `fix_selinux_plugin` |

The marker is the same in both, so the initrd change is the same.

Notes:

- rpm scriptlets cannot do this: `rpm_script_t` cannot enter
  `setfiles_mac_t`.
- `/var` is still relabeled at boot: it is shared with the running
  system, and it is not part of the digest.

Open points:

- [x] Present both versions to the transactional-update and MicroOS
      maintainers (waiting for review):
  - transactional-update: https://github.com/openSUSE/transactional-update/pull/186
  - microos-tools: https://github.com/openSUSE/microos-tools/pull/68
  - microos-tools: https://github.com/openSUSE/microos-tools/pull/69
- [ ] First boot of an image: set the labels when KIWI builds it.

## Without FDE

- [ ] Secure Boot and a locally signed UKI with the digest in
      `.cmdline`. The TPM holds the signing key. This gives
      enforcement, not only detection: the firmware refuses a changed
      UKI, and systemd-stub ignores a command line from outside. With
      a separate kernel and initrd (Type #1 entries) Secure Boot does
      not help the snapshot: shim checks only the kernel, the initrd
      is not signed, and the command line comes from the entry file.
      Details:
      - each snapshot has its own digest: sign a command line addon
        (`.addon.efi`) with only `subvol.digest=`, instead of a new UKI
        for each transaction. sdbootutil already puts the command line
        in an addon (`UKI_CMDLINE="yes"`),
      - without FDE the signing key must not be readable on the disk:
        keep it in the TPM, not exportable, usable only by the
        legitimate running system (a policy on its PCRs), with a TPM
        OpenSSL provider or PKCS#11 for `systemd-sbsign`. Check first
        how sdbootutil stores and protects its addon key,
      - old signed addons stay valid: rollback needs them, but they
        also allow a downgrade to an old vulnerable snapshot (see the
        NV counter below),
      - the `/etc` of the booted snapshot stays unprotected, as with
        FDE.
- [ ] Digest of `/etc` at clean shutdown, signed with the same key.
- [ ] Old UKIs: refuse them, for example with a TPM NV counter.
- Considered: a keyed expected digest, like authenticated btrfs
  (HMAC, with a key sealed in the TPM). The snapper plugin needs the
  key during the transaction, so root can use it too. The signed UKI
  gives the same protection with existing tools.

### Without FDE and without Secure Boot (2026-12-03)

The goal: detect that a snapshot was modified, ideally without the
user (TOTP) and without a server (attestation). Without Secure Boot,
nothing can stop a modified system from booting: the firmware runs
whatever is on the disk. What can be detected locally depends on what
the attacker changes:

| Attacker changes | Detected locally? | How |
|---|---|---|
| The snapshot only | Yes | The check, with the expected digest in an NV index |
| The boot chain, for one boot | Yes, at the next legitimate boot | A gap in the TPM `resetCount` |
| The boot chain, for good | No | Only the user (TOTP), a server, or Secure Boot |

In the last case every boot runs the code of the attacker, and the
legitimate check never runs again. The TPM records the change in the
PCRs, but it does not act by itself: something outside the code of the
attacker must ask it. This is a limit by definition, not a missing
tool: code that the attacker controls cannot report on itself.

After a legitimate boot (the check passed), the guard enforces the
protection at runtime, and root cannot remove it until the next boot.
So: detection at boot, enforcement after it.

- [ ] Expected digest in a TPM NV index, not on the command line (the
      command line can be changed offline without FDE or Secure Boot).
      A sealed blob is not enough: anybody with the TPM can seal any
      value with any policy, so an attacker can seal their own digest
      with the legitimate policy. Instead:
      - an NV index that can be written only under a policy bound to
        the PCRs of the legitimate system (and `NV_Write`): the
        running system writes it in a transaction, a system booted by
        the attacker cannot,
      - a TPM NV counter against rollback (an old digest with an old
        snapshot),
      - the next boot has other PCRs (new digest, maybe new kernel):
        reading needs authorized (signed) policies, like the ones of
        sdbootutil and pcrlock. First experiment: can this be built
        with these tools?
- [ ] Detect a boot of other code between two legitimate boots: the
      TPM increments `resetCount` (in its clock info) at every boot,
      and software cannot set it back. At every legitimate boot, the
      initrd records the value in an NV index that only the legitimate
      system can write. If the next legitimate boot sees a jump of
      more than one, another boot happened in between. A failed boot
      makes a gap too: decide how to tell them apart (for example, the
      record is written early, and an alarm needs a boot with
      unexpected PCRs, seen in the event log).
- [ ] Optional, for a boot chain changed for good: TOTP code at boot
      (like tpm2-totp, anti evil maid): a TOTP seed
      sealed with a policy on the expected kernel (PCR 4) and initrd
      (PCR 9), and on a "verified" measurement that the initrd extends
      after a successful check. The boot shows the code, and the user
      compares it with a phone. A modified boot chain, or a modified
      snapshot, shows no valid code. The seed is a systemd credential
      (`systemd-creds`), decrypted only in memory.
- [ ] Optional, for a boot chain changed for good: remote
      attestation, a TPM quote of the PCRs and of the NvPCR
      `subvol` (the initrd already measures the digest), checked by a
      server, for example Keylime.
- [ ] Check whether TPM policies can use an NvPCR (PolicyNV), to bind
      the TOTP seed directly to the measured digest.
- Considered: hide a small part of the disk (superblock, partition
  table, a header), released by the TPM only to a good boot and put
  back in memory by the initrd, so that the boot cannot continue
  without it. It is obscurity, not a secret: every filesystem can be
  rebuilt without it. btrfs has superblock mirrors (64 MiB, 256 GiB),
  and its tree blocks carry fsid, address, generation and level
  (`btrfs rescue chunk-recover`, `btrfs-find-root`); ext2/3/4 has
  backup superblocks (`e2fsck -b`); XFS has a copy in each allocation
  group; a partition table has a backup or can be found by signatures
  (`testdisk`). The attacker rebuilds it once, offline, and then boots
  a modified initrd. Keyed checksums (authenticated btrfs) do not help
  either: a patched kernel skips the check, and the data is readable
  without the key. Rule: a check that runs in code the attacker
  controls can be skipped; only a secret forces the boot to cooperate,
  and only if it protects data that cannot be rebuilt (in practice,
  encryption).
- Considered, not the goal: release other secrets of the machine only
  after the check (SSH host keys, VPN credentials, the key of a
  dm-integrity `/var`), or put `/etc`, `/var` and `/home` on a
  separate encrypted volume. They protect the secrets or the data of
  the machine, not the snapshot.
