// SPDX-License-Identifier: GPL-2.0-or-later
//
// BPF LSM programs of subvol-guard.
//
// - file_ioctl: refuse to clear the read-only flag of a protected
//   btrfs subvolume (BTRFS_IOC_SUBVOL_SETFLAGS).
// - inode_permission: refuse to write to a protected block device, and
//   to write to a protected subvolume (open for writing, truncate, and
//   create, link, unlink or rename in a directory: they all ask for
//   write permission on the inode or its directory).
// - inode_setattr, the xattr and ACL hooks, file_ioctl and
//   inode_file_setattr: refuse the changes of a protected subvolume that
//   do not ask for write permission (attributes, extended attributes,
//   ACLs, inode flags).  This protects the /etc of the older snapshots,
//   that are writable subvolumes.
// - Self-protection: refuse to detach, replace or add BPF_LSM_CGROUP
//   programs, and to load programs that replace the functions of other
//   programs (BPF_PROG_TYPE_EXT).  The maps are frozen by the loader,
//   so they cannot change from userspace.
//
// The programs are BPF_LSM_CGROUP programs.  The loader attaches them to
// the root cgroup with BPF_PROG_ATTACH: they run for every task, and
// they stay attached with no link, pin or process.  The root cgroup
// cannot be removed, and the only way to detach them is BPF_PROG_DETACH,
// that the bpf hook refuses.  So they stay until the next boot.  They
// return 1 to allow and 0 to refuse (the kernel returns EPERM).
//
// The kernel allows only 10 different hooks for all the BPF_LSM_CGROUP
// programs of the system (CGROUP_LSM_NUM), and the guard uses all of
// them.  This is why one inode_permission hook replaces the hooks for
// open, create, link, unlink and rename.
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
#define MAY_WRITE 0x2
#define S_IFDIR 0040000
#define MAY_APPEND 0x8
#define S_IFMT 00170000
#define S_IFBLK 0060000
#define EPERM 1

#define BTRFS_SUPER_MAGIC 0x9123683E

#define EVENT_SETFLAGS 1
#define EVENT_BLKOPEN 2
#define EVENT_WRITE 3
#define EVENT_GUARD 4

// Keep in sync with print_event in main.rs
#define OP_SETATTR 6
#define OP_XATTR 7
#define OP_IOCTL 8
#define OP_WRITE 9

// Keep in sync with print_event in main.rs
#define GUARD_BPF_CMD 3

typedef struct {
	__u8 b[16];
} uuid_t;

struct super_block {
	unsigned int s_dev;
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

// The registers of the task at the system call: the system call number
// is in orig_ax (x86) or syscallno (arm64).  CO-RE ignores the ___suffix.
// The suffixes must differ from the ones of bpf_tracing.h (pt_regs___arm64)
struct pt_regs___guard_x86 {
	long orig_ax;
} __attribute__((preserve_access_index));

struct pt_regs___guard_arm64 {
	int syscallno;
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

// A task that runs BTRFS_IOC_SNAP_DESTROY on a directory of a protected
// subvolume can delete one subvolume inside it: snapper deletes the /etc
// of old snapshots.  btrfs asks for write permission on the directory
// first, and only then checks that the target is a subvolume.  The
// value is the inode of the directory.  The loader freezes this map, so
// only the BPF programs write to it
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u64);
} destroy_grants SEC(".maps");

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

// The current system call is ioctl (also the 32-bit one)
static int in_ioctl(void)
{
	struct task_struct *task = bpf_get_current_task_btf();
	void *regs = (void *)bpf_task_pt_regs(task);
	long nr = -1;

	if (bpf_core_field_exists(struct pt_regs___guard_x86, orig_ax)) {
		nr = BPF_CORE_READ((struct pt_regs___guard_x86 *)regs, orig_ax);
		return nr == 16 || nr == 54;	/* x86_64, i386 */
	}
	if (bpf_core_field_exists(struct pt_regs___guard_arm64, syscallno)) {
		nr = BPF_CORE_READ((struct pt_regs___guard_arm64 *)regs, syscallno);
		return nr == 29 || nr == 54;	/* arm64, arm */
	}
	return 0;
}

// Write permission on a directory of a protected subvolume, asked by
// BTRFS_IOC_SNAP_DESTROY of the same task, in the same ioctl
static int destroy_granted(struct inode *dir)
{
	struct task_struct *task = bpf_get_current_task_btf();
	__u64 *grant;

	grant = bpf_task_storage_get(&destroy_grants, task, 0, 0);
	if (!grant || *grant != (__u64)dir || !in_ioctl())
		return 0;
	bpf_task_storage_delete(&destroy_grants, task);
	return 1;
}

static int check_ioctl(struct file *file, unsigned int cmd, unsigned long arg, int compat)
{
	struct inode *inode = file->f_inode;
	struct task_struct *task = bpf_get_current_task_btf();
	struct subvol_key key;
	__u64 *grant;

	// A grant is valid only in the ioctl that made it
	if (bpf_task_storage_get(&destroy_grants, task, 0, 0))
		bpf_task_storage_delete(&destroy_grants, task);

	if (cmd == BTRFS_IOC_SNAP_DESTROY || cmd == BTRFS_IOC_SNAP_DESTROY_V2) {
		if (btrfs_subvol(inode, &key) && bpf_map_lookup_elem(&protected_subvols, &key)) {
			grant = bpf_task_storage_get(&destroy_grants, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
			if (grant)
				*grant = (__u64)inode;
		}
		return 0;
	}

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

// The checks return 0 or -EPERM.  BPF_LSM_CGROUP programs return 1 to
// allow and 0 to refuse
static int verdict(int err)
{
	return err ? 0 : 1;
}

SEC("lsm_cgroup/file_ioctl")
int BPF_PROG(guard_ioctl, struct file *file, unsigned int cmd, unsigned long arg)
{
	return verdict(check_ioctl(file, cmd, arg, 0));
}

// 32-bit processes use this hook (Linux 6.8 and later)
SEC("lsm_cgroup/file_ioctl_compat")
int BPF_PROG(guard_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg)
{
	return verdict(check_ioctl(file, cmd, arg, 1));
}

// Every write to an inode asks for write permission on it: open for
// writing and truncate on a file or a block device, and create, link,
// unlink and rename on the directory.  A hard link cannot leave its
// btrfs subvolume, so the directory also tells the subvolume of the
// linked inode
SEC("lsm_cgroup/inode_permission")
int BPF_PROG(guard_permission, struct inode *inode, int mask)
{
	if (!(mask & (MAY_WRITE | MAY_APPEND)) || !inode)
		return 1;
	if ((inode->i_mode & S_IFMT) == S_IFBLK)
		return verdict(check_dev(inode->i_rdev));
	if ((inode->i_mode & S_IFMT) == S_IFDIR && destroy_granted(inode))
		return 1;
	return verdict(check_write(inode, OP_WRITE));
}

SEC("lsm_cgroup/inode_setattr")
int BPF_PROG(guard_setattr, void *idmap, struct dentry *dentry, void *attr)
{
	return verdict(check_dentry(dentry, OP_SETATTR));
}

// The file_setattr() syscall changes the inode flags without the
// ioctls (Linux 6.17 and later).  The loader skips this program on
// older kernels
SEC("lsm_cgroup/inode_file_setattr")
int BPF_PROG(guard_file_setattr, struct dentry *dentry, void *fa)
{
	return verdict(check_dentry(dentry, OP_SETATTR));
}

SEC("lsm_cgroup/inode_setxattr")
int BPF_PROG(guard_setxattr, void *idmap, struct dentry *dentry, const char *name,
	     const void *value, unsigned long size, int flags)
{
	return verdict(check_dentry(dentry, OP_XATTR));
}

SEC("lsm_cgroup/inode_removexattr")
int BPF_PROG(guard_removexattr, void *idmap, struct dentry *dentry, const char *name)
{
	return verdict(check_dentry(dentry, OP_XATTR));
}

SEC("lsm_cgroup/inode_set_acl")
int BPF_PROG(guard_set_acl, void *idmap, struct dentry *dentry, const char *acl_name, void *kacl)
{
	return verdict(check_dentry(dentry, OP_XATTR));
}

SEC("lsm_cgroup/inode_remove_acl")
int BPF_PROG(guard_remove_acl, void *idmap, struct dentry *dentry, const char *acl_name)
{
	return verdict(check_dentry(dentry, OP_XATTR));
}

// Self-protection: refuse to attach, replace or detach BPF_LSM_CGROUP
// programs (BPF_PROG_ATTACH with BPF_F_REPLACE replaces a program), and
// to load programs that replace the functions of other programs.  The
// loader attaches this program last, after the others.  Other program
// types and links stay allowed: systemd attaches cgroup programs for
// IPAddressDeny= and DeviceAllow=
SEC("lsm_cgroup/bpf")
int BPF_PROG(guard_bpf, int cmd, union bpf_attr *attr, unsigned int size, _Bool kernel)
{
	__u32 type = 0;

	switch (cmd) {
	case BPF_PROG_LOAD:
		bpf_probe_read_kernel(&type, sizeof(type), &attr->prog_type);
		if (type != BPF_PROG_TYPE_EXT)
			return 1;
		break;
	case BPF_PROG_ATTACH:
	case BPF_PROG_DETACH:
		bpf_probe_read_kernel(&type, sizeof(type), &attr->attach_type);
		if (type != BPF_LSM_CGROUP)
			return 1;
		break;
	case BPF_LINK_CREATE:
		bpf_probe_read_kernel(&type, sizeof(type), &attr->link_create.attach_type);
		if (type != BPF_LSM_CGROUP)
			return 1;
		break;
	default:
		return 1;
	}
	send_event(EVENT_GUARD, 0, GUARD_BPF_CMD, cmd, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
