# TODO

## Boot check

- [ ] Compute the digest at the end of each transaction (snapper or
      tukit plugin), after the snapshot is read-only and after the
      `50-etc` plugin.
- [ ] sdbootutil: add `subvol.digest=<hex>` to the boot entry of each
      snapshot.
- [ ] Initrd service: compute the digest of `/sysroot` before
      switch-root. If it is not the value in the command line, stop
      the boot.
- [ ] Extend the digest into an NvPCR (for example `subvol`). NvPCRs
      need a measured UKI boot (systemd-stub measures PCR 11); they do
      not work with GRUB.

## Runtime protection

- [ ] Guard in Rust with libbpf-rs (`guard/`):
  - [x] refuse to clear `ro` on protected snapshots (`--root`,
        `--subvol`),
  - [ ] protect the snapshots older than the booted one,
  - [x] refuse to open the root block devices for writing,
  - [ ] build it in OBS (`BuildRequires: clang libbpf-devel`),
  - [ ] load it from the initrd, before switch-root,
  - [ ] protect itself: refuse to detach its links or change its maps,
  - [ ] extend the events into the NvPCR.
- [ ] Check the digest of the base snapshot when a transaction starts.
      Refuse to continue if it is not the booted value.
- [ ] Kernel: lockdown in integrity mode, and
      `bdev_allow_write_mounted=0`.

## SELinux relabel

Today `98selinux-microos` makes the booted snapshot writable in the
initrd and runs `setfiles` when `/etc/selinux/.autorelabel` exists.
`selinux-policy-targeted` creates this file in every transaction that
updates the policy. This changes the snapshot after the transaction
and after its digest.

Solution, tested on .220:

1. In the transaction, label the new snapshot with the new policy:

   ```bash
   runcon -t setfiles_mac_t setfiles -c <new policy> -r <snapshot> \
       <new file_contexts> <snapshot>
   ```

   `setfiles_mac_t` has `mac_admin`, so the kernel stores contexts
   that the running policy does not know yet. Plain `setfiles` fails
   with "Invalid argument".
2. Remove `.autorelabel`, so the initrd does not relabel.
3. The initrd must not change a snapshot that has a digest.

Open points:

- [ ] Check that the domain of tukit can enter `setfiles_mac_t`.
- [ ] First boot of an image: set the labels when KIWI builds it.
- [ ] Present it to the SELinux or MicroOS maintainers.

## Without FDE

- [ ] Secure Boot and a locally signed UKI with the digest in
      `.cmdline`. The TPM holds the signing key.
- [ ] Digest of `/etc` at clean shutdown, signed with the same key.
- [ ] Old UKIs: refuse them, for example with a TPM NV counter.
