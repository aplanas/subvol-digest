// SPDX-License-Identifier: GPL-2.0-or-later
//
// BPF LSM programs of subvol-guard.
//
// - file_ioctl: refuse to clear the read-only flag of a protected
//   btrfs subvolume (BTRFS_IOC_SUBVOL_SETFLAGS).
// - file_open: refuse to open a protected block device for writing.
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

#define EVENT_SETFLAGS 1
#define EVENT_BLKOPEN 2

struct inode {
	unsigned short i_mode;
	unsigned int i_rdev;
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

// Subvolume ids to protect
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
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

SEC("lsm/file_ioctl")
int BPF_PROG(guard_ioctl, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
	struct btrfs_inode *inode;
	__u64 flags = 0;
	__u64 subvol;
	__u32 denied = 0;

	if (ret != 0 || cmd != BTRFS_IOC_SUBVOL_SETFLAGS)
		return ret;

	bpf_probe_read_user(&flags, sizeof(flags), (void *)arg);
	inode = (void *)file->f_inode - bpf_core_field_offset(struct btrfs_inode, vfs_inode);
	subvol = BPF_CORE_READ(inode, root, root_key.objectid);

	if (!(flags & BTRFS_SUBVOL_RDONLY) && bpf_map_lookup_elem(&protected_subvols, &subvol))
		denied = 1;

	send_event(EVENT_SETFLAGS, subvol, flags, 0, denied);
	return denied ? -EPERM : 0;
}

SEC("lsm/file_open")
int BPF_PROG(guard_open, struct file *file, int ret)
{
	struct inode *inode = file->f_inode;
	__u32 dev;

	if (ret != 0)
		return ret;
	if ((inode->i_mode & S_IFMT) != S_IFBLK || !(file->f_mode & FMODE_WRITE))
		return 0;

	dev = inode->i_rdev;
	if (!bpf_map_lookup_elem(&protected_devs, &dev))
		return 0;

	send_event(EVENT_BLKOPEN, 0, 0, dev, 1);
	return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
