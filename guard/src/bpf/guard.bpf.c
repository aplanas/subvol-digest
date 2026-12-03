// SPDX-License-Identifier: GPL-2.0-or-later
//
// BPF LSM programs of subvol-guard.
//
// - file_ioctl: refuse to clear the read-only flag of a protected
//   btrfs subvolume (BTRFS_IOC_SUBVOL_SETFLAGS).
// - file_open: refuse to open a protected block device for writing.
// - file_open and the inode hooks: refuse to change the files of a
//   protected subvolume (open for writing, create, link, unlink,
//   rename, attributes and extended attributes).  This protects the
//   /etc of the older snapshots, that are writable subvolumes.
// - Self-protection: refuse to remove the pinned links (unlink, rename
//   or rmdir in their bpffs directory), to unmount that bpffs, to
//   detach or replace a link, and to load programs that replace the
//   functions of other programs (BPF_PROG_TYPE_EXT).  The maps are
//   frozen by the loader, so they cannot change from userspace.
//
// The kernel types are declared here with only the fields we read.
// CO-RE fixes their offsets for the running kernel, so the program does
// not need a vmlinux.h made from the kernel of the build host.

#include <linux/bpf.h>
#include <linux/btrfs.h>
#include <linux/fs.h>
#include <linux/fsverity.h>
#include <linux/nvme_ioctl.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// The ioctl numbers come from the uapi headers, so they have the
// encoding of the architecture of the build.  SG_IO is the same on all
// of them, and scsi/sg.h is a libc header
#define SG_IO 0x2285
#define BTRFS_SUBVOL_RDONLY (1ULL << 1)
#define FMODE_WRITE 0x2
#define S_IFMT 00170000
#define S_IFBLK 0060000
#define EPERM 1

#define BTRFS_SUPER_MAGIC 0x9123683E
#define BPF_FS_MAGIC 0xcafe4a11

#define EVENT_SETFLAGS 1
#define EVENT_BLKOPEN 2
#define EVENT_WRITE 3
#define EVENT_GUARD 4

// Keep in sync with print_event in main.rs
#define OP_OPEN 1
#define OP_CREATE 2
#define OP_LINK 3
#define OP_UNLINK 4
#define OP_RENAME 5
#define OP_SETATTR 6
#define OP_XATTR 7
#define OP_IOCTL 8

// Keep in sync with print_event in main.rs
#define GUARD_PIN 1
#define GUARD_UMOUNT 2
#define GUARD_BPF_CMD 3

typedef struct {
	__u8 b[16];
} uuid_t;

struct super_block {
	unsigned int s_dev;
	unsigned long s_magic;
	uuid_t s_uuid;	/* btrfs copies its fsid here */
} __attribute__((preserve_access_index));

struct vfsmount {
	struct super_block *mnt_sb;
} __attribute__((preserve_access_index));

struct inode {
	unsigned short i_mode;
	unsigned int i_rdev;
	unsigned long i_ino;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct dentry {
	struct inode *d_inode;
} __attribute__((preserve_access_index));

struct file {
	struct inode *f_inode;
	unsigned int f_mode;
} __attribute__((preserve_access_index));

struct btrfs_key {
	__u64 objectid;
} __attribute__((preserve_access_index));

struct btrfs_root {
	struct btrfs_key root_key;
} __attribute__((preserve_access_index));

struct btrfs_inode {
	struct btrfs_root *root;
	struct inode vfs_inode;
} __attribute__((preserve_access_index));

// A subvolume of a file system: subvolume ids are unique only inside
// one btrfs file system, so the key has the fsid of the file system
// too.  Keep in sync with SubvolKey in main.rs
struct subvol_key {
	__u8 fsid[16];
	__u64 subvol;
};

// Keep in sync with Event in main.rs
struct event {
	__u32 kind;
	__u32 pid;
	__u64 subvol;
	__u64 flags;
	__u32 dev;
	__u32 denied;
	char comm[16];
};

// Subvolume ids that cannot become writable (the booted snapshot)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct subvol_key);
	__type(value, __u8);
} readonly_subvols SEC(".maps");

// Subvolume ids whose files cannot change (the booted snapshot, the
// older snapshots and their /etc).  An older snapshot can become
// writable, so snapper can delete it, but its files cannot change.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, struct subvol_key);
	__type(value, __u8);
} protected_subvols SEC(".maps");

// Block devices to protect, as kernel dev_t (major << 20 | minor)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} protected_devs SEC(".maps");

// The bpffs directory of the pinned links.  Keep in sync with
// guard_dir in main.rs
struct guard_dir {
	__u32 dev;	/* kernel dev_t of the bpffs */
	__u32 pad;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, struct guard_dir);
	__type(value, __u8);
} guard_dirs SEC(".maps");

// The bpffs of the pinned links, as kernel dev_t
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u8);
} guard_fs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} events SEC(".maps");

static void send_event(__u32 kind, __u64 subvol, __u64 flags, __u32 dev, __u32 denied)
{
	struct event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return;
	e->kind = kind;
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->subvol = subvol;
	e->flags = flags;
	e->dev = dev;
	e->denied = denied;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	bpf_ringbuf_submit(e, 0);
}

// File system and subvolume of a btrfs inode.  Returns 0 for an inode
// of another file system
static int btrfs_subvol(struct inode *inode, struct subvol_key *key)
{
	struct super_block *sb;
	struct btrfs_inode *bi;

	if (!inode)
		return 0;
	sb = BPF_CORE_READ(inode, i_sb);
	if (!sb || BPF_CORE_READ(sb, s_magic) != BTRFS_SUPER_MAGIC)
		return 0;
	if (bpf_core_read(key->fsid, sizeof(key->fsid), &sb->s_uuid))
		return 0;
	bi = (void *)inode - bpf_core_field_offset(struct btrfs_inode, vfs_inode);
	key->subvol = BPF_CORE_READ(bi, root, root_key.objectid);
	return 1;
}

// Refuse a change of a file of a protected subvolume
static int check_write(struct inode *inode, __u64 op)
{
	struct subvol_key key;

	if (!btrfs_subvol(inode, &key) || !bpf_map_lookup_elem(&protected_subvols, &key))
		return 0;
	send_event(EVENT_WRITE, key.subvol, op, 0, 1);
	return -EPERM;
}

static int check_dentry(struct dentry *dentry, __u64 op)
{
	return check_write(BPF_CORE_READ(dentry, d_inode), op);
}

static int is_guard_dir(struct inode *inode)
{
	struct guard_dir key = {};

	if (!inode)
		return 0;
	key.dev = BPF_CORE_READ(inode, i_sb, s_dev);
	key.ino = BPF_CORE_READ(inode, i_ino);
	return bpf_map_lookup_elem(&guard_dirs, &key) != NULL;
}

// Refuse to remove or rename the pinned links, or their directory.
// The directory and the entry are on the same file system, so only a
// bpffs needs the lookups
static int check_pins(struct inode *dir, struct dentry *dentry)
{
	if (!dir || BPF_CORE_READ(dir, i_sb, s_magic) != BPF_FS_MAGIC)
		return 0;
	if (!is_guard_dir(dir) && !is_guard_dir(BPF_CORE_READ(dentry, d_inode)))
		return 0;
	send_event(EVENT_GUARD, 0, GUARD_PIN, 0, 1);
	return -EPERM;
}

// Ioctls that change the files of a subvolume without the inode hooks:
// inode flags (chattr), defrag (extents), dedupe, fs-verity (inode
// flags and items, on a read-only file descriptor), and new subvolumes
// inside it (a deleted /etc of an old
// snapshot could be created again).  Deleting a subvolume stays
// allowed: snapper deletes old snapshots
static int changes_files(unsigned int cmd, int compat)
{
	if (compat && cmd == FS_IOC32_SETFLAGS)
		return 1;
	switch (cmd) {
	case FS_IOC_SETFLAGS:
	case FS_IOC_FSSETXATTR:
	// The hook only sees the source of a dedupe, not the destinations
	// (see "Limits" in docs/system.md)
	case FIDEDUPERANGE:
	case FS_IOC_ENABLE_VERITY:
	case BTRFS_IOC_DEFRAG:
	case BTRFS_IOC_DEFRAG_RANGE:
	case BTRFS_IOC_SUBVOL_CREATE:
	case BTRFS_IOC_SUBVOL_CREATE_V2:
	case BTRFS_IOC_SNAP_CREATE:
	case BTRFS_IOC_SNAP_CREATE_V2:
		return 1;
	}
	return 0;
}

// SCSI and NVMe passthrough: they write to the device on a read-only
// file descriptor
static int is_passthrough(unsigned int cmd)
{
	switch (cmd) {
	case SG_IO:
	case NVME_IOCTL_ADMIN_CMD:
	case NVME_IOCTL_SUBMIT_IO:
	case NVME_IOCTL_IO_CMD:
	case NVME_IOCTL_ADMIN64_CMD:
	case NVME_IOCTL_IO64_CMD:
	case NVME_IOCTL_IO64_CMD_VEC:
		return 1;
	}
	return 0;
}

// Refuse a write to a protected block device
static int check_dev(__u32 dev)
{
	if (!bpf_map_lookup_elem(&protected_devs, &dev))
		return 0;
	send_event(EVENT_BLKOPEN, 0, 0, dev, 1);
	return -EPERM;
}

static int check_ioctl(struct file *file, unsigned int cmd, unsigned long arg, int compat)
{
	struct inode *inode = file->f_inode;
	struct subvol_key key;

	// Most ioctls are not of interest: test cmd before reading memory
	if (cmd != BTRFS_IOC_SUBVOL_SETFLAGS && !changes_files(cmd, compat) && !is_passthrough(cmd))
		return 0;

	if ((inode->i_mode & S_IFMT) == S_IFBLK)
		return is_passthrough(cmd) ? check_dev(inode->i_rdev) : 0;

	if (!btrfs_subvol(inode, &key))
		return 0;

	// The booted snapshot cannot change its flags at all.  Checking
	// the new flags is not safe: btrfs reads them again from user
	// memory, and another thread can change them in between
	if (cmd == BTRFS_IOC_SUBVOL_SETFLAGS) {
		int denied = bpf_map_lookup_elem(&readonly_subvols, &key) != NULL;
		__u64 flags = 0;

		// Only for the log
		bpf_probe_read_user(&flags, sizeof(flags), (void *)arg);
		send_event(EVENT_SETFLAGS, key.subvol, flags, 0, denied);
		return denied ? -EPERM : 0;
	}

	if (changes_files(cmd, compat) && bpf_map_lookup_elem(&protected_subvols, &key)) {
		send_event(EVENT_WRITE, key.subvol, OP_IOCTL, cmd, 1);
		return -EPERM;
	}
	return 0;
}

SEC("lsm/file_ioctl")
int BPF_PROG(guard_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	return ret ? ret : check_ioctl(file, cmd, arg, 0);
}

// 32-bit processes use this hook (Linux 6.8 and later)
SEC("lsm/file_ioctl_compat")
int BPF_PROG(guard_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	return ret ? ret : check_ioctl(file, cmd, arg, 1);
}

SEC("lsm/file_open")
int BPF_PROG(guard_open, struct file *file, int ret)
{
	struct inode *inode = file->f_inode;

	if (ret != 0)
		return ret;
	if (!(file->f_mode & FMODE_WRITE))
		return 0;
	if ((inode->i_mode & S_IFMT) == S_IFBLK)
		return check_dev(inode->i_rdev);
	return check_write(inode, OP_OPEN);
}

SEC("lsm/inode_create")
int BPF_PROG(guard_create, struct inode *dir, struct dentry *dentry, unsigned short mode, int ret)
{
	return ret ? ret : check_write(dir, OP_CREATE);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(guard_mkdir, struct inode *dir, struct dentry *dentry, unsigned short mode, int ret)
{
	return ret ? ret : check_write(dir, OP_CREATE);
}

SEC("lsm/inode_mknod")
int BPF_PROG(guard_mknod, struct inode *dir, struct dentry *dentry, unsigned short mode, unsigned int dev, int ret)
{
	return ret ? ret : check_write(dir, OP_CREATE);
}

SEC("lsm/inode_symlink")
int BPF_PROG(guard_symlink, struct inode *dir, struct dentry *dentry, const char *old_name, int ret)
{
	return ret ? ret : check_write(dir, OP_CREATE);
}

// A new link changes the number of links of the inode too
SEC("lsm/inode_link")
int BPF_PROG(guard_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	ret = check_write(dir, OP_LINK);
	return ret ? ret : check_dentry(old_dentry, OP_LINK);
}

static int check_remove(struct inode *dir, struct dentry *dentry)
{
	int ret = check_write(dir, OP_UNLINK);

	return ret ? ret : check_pins(dir, dentry);
}

SEC("lsm/inode_unlink")
int BPF_PROG(guard_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : check_remove(dir, dentry);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(guard_rmdir, struct inode *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : check_remove(dir, dentry);
}

SEC("lsm/inode_rename")
int BPF_PROG(guard_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	if ((ret = check_write(old_dir, OP_RENAME)))
		return ret;
	if (new_dir != old_dir && (ret = check_write(new_dir, OP_RENAME)))
		return ret;
	if ((ret = check_pins(old_dir, old_dentry)))
		return ret;
	return check_pins(new_dir, new_dentry);
}

SEC("lsm/inode_setattr")
int BPF_PROG(guard_setattr, void *idmap, struct dentry *dentry, void *attr, int ret)
{
	return ret ? ret : check_dentry(dentry, OP_SETATTR);
}

// The file_setattr() syscall changes the inode flags without the
// ioctls (Linux 6.17 and later).  The loader skips this program on
// older kernels
SEC("lsm/inode_file_setattr")
int BPF_PROG(guard_file_setattr, struct dentry *dentry, void *fa, int ret)
{
	return ret ? ret : check_dentry(dentry, OP_SETATTR);
}

SEC("lsm/inode_setxattr")
int BPF_PROG(guard_setxattr, void *idmap, struct dentry *dentry, const char *name,
	     const void *value, unsigned long size, int flags, int ret)
{
	return ret ? ret : check_dentry(dentry, OP_XATTR);
}

SEC("lsm/inode_removexattr")
int BPF_PROG(guard_removexattr, void *idmap, struct dentry *dentry, const char *name, int ret)
{
	return ret ? ret : check_dentry(dentry, OP_XATTR);
}

SEC("lsm/inode_set_acl")
int BPF_PROG(guard_set_acl, void *idmap, struct dentry *dentry, const char *acl_name, void *kacl, int ret)
{
	return ret ? ret : check_dentry(dentry, OP_XATTR);
}

SEC("lsm/inode_remove_acl")
int BPF_PROG(guard_remove_acl, void *idmap, struct dentry *dentry, const char *acl_name, int ret)
{
	return ret ? ret : check_dentry(dentry, OP_XATTR);
}

// Refuse to unmount the bpffs of the pinned links: it drops the links
SEC("lsm/sb_umount")
int BPF_PROG(guard_umount, struct vfsmount *mnt, int flags, int ret)
{
	struct super_block *sb;
	__u32 dev;

	if (ret)
		return ret;
	sb = BPF_CORE_READ(mnt, mnt_sb);
	if (!sb || BPF_CORE_READ(sb, s_magic) != BPF_FS_MAGIC)
		return 0;
	dev = BPF_CORE_READ(sb, s_dev);
	if (!bpf_map_lookup_elem(&guard_fs, &dev))
		return 0;
	send_event(EVENT_GUARD, 0, GUARD_UMOUNT, dev, 1);
	return -EPERM;
}

// Refuse to detach or replace a link, and to load programs that replace
// the functions of other programs
SEC("lsm/bpf")
int BPF_PROG(guard_bpf, int cmd, union bpf_attr *attr, unsigned int size, _Bool kernel, int ret)
{
	__u32 prog_type = 0;

	if (ret)
		return ret;
	if (cmd == BPF_PROG_LOAD) {
		bpf_probe_read_kernel(&prog_type, sizeof(prog_type), &attr->prog_type);
		if (prog_type != BPF_PROG_TYPE_EXT)
			return 0;
	} else if (cmd != BPF_LINK_DETACH && cmd != BPF_LINK_UPDATE) {
		return 0;
	}
	send_event(EVENT_GUARD, 0, GUARD_BPF_CMD, cmd, 1);
	return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
