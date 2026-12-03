# subvol-digest snapper plugin: SELinux denials (selinux-policy-targeted-20261116)

Package: subvol-digest-snapper 0.1.1 (devel:microos), plugin
`/usr/lib/snapper/plugins/60-subvol-digest.snapper`. System: openSUSE
MicroOS, Linux 7.3.6, snapper 0.13.1, transactional-update 6.2.1,
SELinux enforcing.

The plugin writes the digest of a snapshot, when it becomes read-only,
as a kernel command line drop-in in the `/etc` of the snapshot
(`etc/kernel/cmdline.d/90-subvol-digest.conf`). When a snapshot is
created, it checks that the base snapshot was not modified: it reads
the expected digest from `/proc/cmdline` (booted snapshot) or from the
drop-in of the base, and computes the digest again with
`subvol-digest` (btrfs tree search ioctls).

The types must be in the base policy, not in a module of the package:
a module installed in a transaction is not loaded in the running
kernel, so rpm cannot label the plugin, and a relabel at the next boot
changes the snapshot after its digest.

## How the denials were collected

1. A module with only `snapper_plugin_template(subvol_digest)` and
   `permissive snapper_subvol_digest_plugin_t`, loaded at priority 500,
   with the dontaudit rules disabled (`semodule -DB`).
2. The plugin ran in all its paths, started by snapperd:
   - `transactional-update run true`: the base is the booted snapshot,
     the expected digest comes from `/proc/cmdline`,
   - `transactional-update --continue run true`: the base is not
     booted, the expected digest comes from its drop-in,
   - `snapper create`, then `snapper modify --read-write` (the drop-in
     is removed) and `snapper modify --read-only` (the drop-in is
     written again), also without the directory `kernel/cmdline.d`,
   - with and without `/etc/subvol-digest.conf`.
3. The proposed rules were checked in enforcing mode, in all the paths
   above. With them, the only denials left are the ones that the
   policy already hides (see the end).

The permissive run did not log `capability sys_admin`. Without it, in
enforcing mode, `btrfs` and `subvol-digest` fail and the plugin stops
the transaction. Those two denials come from the enforcing run.

## AVCs

The plugin is a shell script that runs `subvol-digest`, `btrfs`,
`stat`, `cat`, `rm`, `mkdir` and `mv`.
```
type=AVC msg=audit(1796306853.595:2037): avc:  denied  { execute } for  pid=8041 comm="60-subvol-diges" name="stat" dev="dm-0" ino=3339 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:bin_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306853.595:2038): avc:  denied  { execute_no_trans } for  pid=8042 comm="60-subvol-diges" path="/usr/bin/stat" dev="dm-0" ino=3339 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:bin_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306850.019:2015): avc:  denied  { execute } for  pid=8010 comm="60-subvol-diges" path="/usr/bin/bash" dev="dm-0" ino=2952 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:shell_exec_t:s0 tclass=file permissive=1
```

bash reads `/etc/passwd`. The other snapper plugins hide this with
`auth_dontaudit_read_passwd_file`, and the plugin works without it.
```
type=AVC msg=audit(1796306850.021:2016): avc:  denied  { read } for  pid=8010 comm="60-subvol-diges" name="passwd" dev="dm-0" ino=355 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306850.021:2017): avc:  denied  { open } for  pid=8010 comm="60-subvol-diges" path="/etc/passwd" dev="dm-0" ino=355 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306850.021:2018): avc:  denied  { getattr } for  pid=8010 comm="60-subvol-diges" path="/etc/passwd" dev="dm-0" ino=355 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:passwd_file_t:s0 tclass=file permissive=1
```

The plugin lists the snapshots in `/.snapshots`. `btrfs` opens the
snapshot directories, and calls `BTRFS_IOC_FS_INFO` (`ioctlcmd=0x941f`).
```
type=AVC msg=audit(1796306853.597:2039): avc:  denied  { search } for  pid=8042 comm="stat" name=".snapshots" dev="dm-0" ino=256 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306853.597:2040): avc:  denied  { search } for  pid=8042 comm="stat" name="72" dev="dm-0" ino=496 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306860.977:2093): avc:  denied  { getattr } for  pid=8240 comm="btrfs" path="/.snapshots/72" dev="dm-0" ino=496 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306860.977:2094): avc:  denied  { read } for  pid=8240 comm="btrfs" name="72" dev="dm-0" ino=496 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306860.977:2095): avc:  denied  { read open } for  pid=8240 comm="btrfs" path="/.snapshots/72" dev="dm-0" ino=496 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306860.977:2096): avc:  denied  { ioctl } for  pid=8240 comm="btrfs" path="/.snapshots/72" dev="dm-0" ino=496 ioctlcmd=0x941f scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306871.931:2171): avc:  denied  { search } for  pid=9139 comm="stat" name="73" dev="dm-0" ino=499 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306880.927:2233): avc:  denied  { getattr } for  pid=9409 comm="btrfs" path="/.snapshots/73" dev="dm-0" ino=499 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306880.927:2234): avc:  denied  { read } for  pid=9409 comm="btrfs" name="73" dev="dm-0" ino=499 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306880.927:2235): avc:  denied  { read open } for  pid=9409 comm="btrfs" path="/.snapshots/73" dev="dm-0" ino=499 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306880.927:2236): avc:  denied  { ioctl } for  pid=9409 comm="btrfs" path="/.snapshots/73" dev="dm-0" ino=499 ioctlcmd=0x941f scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:snapperd_data_t:s0 tclass=dir permissive=1
```

`btrfs subvolume show` and `btrfs subvolume list` call statfs.
```
type=AVC msg=audit(1796306853.603:2041): avc:  denied  { getattr } for  pid=8043 comm="btrfs" name="/" dev="dm-0" ino=256 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:fs_t:s0 tclass=filesystem permissive=1
```

`btrfs` (subvolume list and flags) and `subvol-digest` (tree search
ioctls) need `CAP_SYS_ADMIN`. From the enforcing run:
```
type=AVC msg=audit(1796307118.355:2712): avc:  denied  { sys_admin } for  pid=11249 comm="btrfs" capability=21  scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tclass=capability permissive=0
type=AVC msg=audit(1796307125.540:2743): avc:  denied  { sys_admin } for  pid=11381 comm="btrfs" capability=21  scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tclass=capability permissive=0
type=AVC msg=audit(1796307133.722:2815): avc:  denied  { sys_admin } for  pid=11473 comm="subvol-digest" capability=21  scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tclass=capability permissive=0
```

The expected digest of the booted snapshot is in `/proc/cmdline`.
```
type=AVC msg=audit(1796306853.642:2042): avc:  denied  { read } for  pid=8058 comm="cat" name="cmdline" dev="proc" ino=4026532013 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:proc_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306853.642:2043): avc:  denied  { open } for  pid=8058 comm="cat" path="/proc/cmdline" dev="proc" ino=4026532013 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:proc_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306853.643:2044): avc:  denied  { getattr } for  pid=8058 comm="cat" path="/proc/cmdline" dev="proc" ino=4026532013 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:proc_t:s0 tclass=file permissive=1
```

The plugin writes the drop-in (a temporary file, then `mv`), and
removes it when a snapshot becomes writable. The `/etc` of a snapshot
is labeled `etc_t`. When `kernel/cmdline.d` does not exist, the plugin
creates it (`mkdir -p`): this needs `files_manage_etc_dirs`, checked in
the enforcing run.
```
type=AVC msg=audit(1796306853.884:2045): avc:  denied  { write } for  pid=8064 comm="rm" name="cmdline.d" dev="dm-0" ino=2497 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306853.884:2046): avc:  denied  { remove_name } for  pid=8064 comm="rm" name="90-subvol-digest.conf" dev="dm-0" ino=19007 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306861.247:2097): avc:  denied  { write } for  pid=8237 comm="60-subvol-diges" name="cmdline.d" dev="dm-0" ino=2497 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306861.247:2098): avc:  denied  { add_name } for  pid=8237 comm="60-subvol-diges" name="90-subvol-digest.conf.new" scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306861.250:2101): avc:  denied  { write } for  pid=8245 comm="mv" name="cmdline.d" dev="dm-0" ino=2497 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306881.211:2243): avc:  denied  { remove_name } for  pid=9414 comm="mv" name="90-subvol-digest.conf.new" dev="dm-0" ino=22650 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=dir permissive=1
type=AVC msg=audit(1796306853.884:2047): avc:  denied  { unlink } for  pid=8064 comm="rm" name="90-subvol-digest.conf" dev="dm-0" ino=19007 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306861.247:2099): avc:  denied  { create } for  pid=8237 comm="60-subvol-diges" name="90-subvol-digest.conf.new" scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306861.247:2100): avc:  denied  { write } for  pid=8237 comm="60-subvol-diges" path="/.snapshots/72/snapshot/etc/kernel/cmdline.d/90-subvol-digest.conf.new" dev="dm-0" ino=22649 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306861.250:2103): avc:  denied  { rename } for  pid=8245 comm="mv" name="90-subvol-digest.conf.new" dev="dm-0" ino=22649 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=1
type=AVC msg=audit(1796306881.207:2240): avc:  denied  { write } for  pid=9406 comm="60-subvol-diges" path="/.snapshots/73/snapshot/etc/kernel/cmdline.d/90-subvol-digest.conf.new" dev="dm-0" ino=22650 scontext=system_u:system_r:snapper_subvol_digest_plugin_t:s0 tcontext=system_u:object_r:etc_t:s0 tclass=file permissive=1
```

## Proposed rules (snapper.te)

```
### snapper subvol-digest plugin

# needed because its a shell script, that runs subvol-digest, btrfs,
# stat, cat, rm, mkdir and mv
corecmd_exec_bin(snapper_subvol_digest_plugin_t)
corecmd_exec_shell(snapper_subvol_digest_plugin_t)
optional_policy(`
	auth_dontaudit_read_passwd_file(snapper_subvol_digest_plugin_t)
')

# btrfs tree search ioctls (subvol-digest), subvolume list and flags (btrfs)
allow snapper_subvol_digest_plugin_t self:capability sys_admin;
# btrfs subvolume show and list (statfs)
fs_getattr_xattr_fs(snapper_subvol_digest_plugin_t)

# The expected digest of the booted snapshot is in /proc/cmdline
kernel_read_system_state(snapper_subvol_digest_plugin_t)

# /.snapshots/<N>/snapshot
allow snapper_subvol_digest_plugin_t snapperd_data_t:dir list_dir_perms;

# <snapshot>/etc/kernel/cmdline.d/90-subvol-digest.conf, and
# /etc/subvol-digest.conf
files_manage_etc_dirs(snapper_subvol_digest_plugin_t)
files_manage_etc_files(snapper_subvol_digest_plugin_t)
```

And in snapper.te, next to the other plugins:
```
snapper_plugin_template(subvol_digest);
```

And in snapper.fc:
```
/usr/lib/snapper/plugins/60-subvol-digest\.snapper	--	gen_context(system_u:object_r:snapper_subvol_digest_plugin_exec_t,s0)
```

Not needed: `files_list_root`. The enforcing run has no denial on the
root directory without it.

## Denials already hidden by the policy

With the dontaudit rules disabled, these remain. They do not stop the
plugin, and the policy already hides them: `noatsecure`, `rlimitinh`
and `siginh` by `snapper_plugin_template`, and the read of
`/etc/passwd` by `auth_dontaudit_read_passwd_file`.
