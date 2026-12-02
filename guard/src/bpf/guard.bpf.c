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
//
// The kernel types are declared here with only the fields we read.
// CO-RE fixes their offsets for the running kernel, so the program does
// not need a vmlinux.h made from the kernel of the build host.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define BTRFS_IOC_SUBVOL_SETFLAGS 0x4008941AU
#define BTRFS_SUBVOL_RDONLY (1ULL << 1)
#define FMODE_WRITE 0x2
#define S_IFMT 00170000
#define S_IFBLK 0060000
#define EPERM 1

#define BTRFS_SUPER_MAGIC 0x9123683E

#define EVENT_SETFLAGS 1
#define EVENT_BLKOPEN 2
#define EVENT_WRITE 3

// Keep in sync with print_event in main.rs
#define OP_OPEN 1
#define OP_CREATE 2
#define OP_LINK 3
#define OP_UNLINK 4
#define OP_RENAME 5
#define OP_SETATTR 6
#define OP_XATTR 7

typedef struct {
	__u8 b[16];
} uuid_t;

struct super_block {
	unsigned long s_magic;
	uuid_t s_uuid;	/* btrfs copies its fsid here */
} __attribute__((preserve_access_index));

struct inode {
	unsigned short i_mode;
	unsigned int i_rdev;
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

SEC("lsm/file_ioctl")
int BPF_PROG(guard_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	struct subvol_key key;
	__u64 flags = 0;
	__u32 denied = 0;

	if (ret != 0 || cmd != BTRFS_IOC_SUBVOL_SETFLAGS)
		return ret;

	if (!btrfs_subvol(file->f_inode, &key))
		return 0;
	bpf_probe_read_user(&flags, sizeof(flags), (void *)arg);

	if (!(flags & BTRFS_SUBVOL_RDONLY) && bpf_map_lookup_elem(&readonly_subvols, &key))
		denied = 1;

	send_event(EVENT_SETFLAGS, key.subvol, flags, 0, denied);
	return denied ? -EPERM : 0;
}

SEC("lsm/file_open")
int BPF_PROG(guard_open, struct file *file, int ret)
{
	struct inode *inode = file->f_inode;
	__u32 dev;

	if (ret != 0)
		return ret;
	if (!(file->f_mode & FMODE_WRITE))
		return 0;
	if ((inode->i_mode & S_IFMT) != S_IFBLK)
		return check_write(inode, OP_OPEN);

	dev = inode->i_rdev;
	if (!bpf_map_lookup_elem(&protected_devs, &dev))
		return 0;

	send_event(EVENT_BLKOPEN, 0, 0, dev, 1);
	return -EPERM;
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

SEC("lsm/inode_unlink")
int BPF_PROG(guard_unlink, struct inode *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : check_write(dir, OP_UNLINK);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(guard_rmdir, struct inode *dir, struct dentry *dentry, int ret)
{
	return ret ? ret : check_write(dir, OP_UNLINK);
}

SEC("lsm/inode_rename")
int BPF_PROG(guard_rename, struct inode *old_dir, struct dentry *old_dentry,
	     struct inode *new_dir, struct dentry *new_dentry, int ret)
{
	if (ret)
		return ret;
	ret = check_write(old_dir, OP_RENAME);
	return ret ? ret : check_write(new_dir, OP_RENAME);
}

SEC("lsm/inode_setattr")
int BPF_PROG(guard_setattr, void *idmap, struct dentry *dentry, void *attr, int ret)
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

char LICENSE[] SEC("license") = "GPL";
