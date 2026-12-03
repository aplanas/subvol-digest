//! btrfs ioctl numbers, with the encoding of the target architecture
//! (powerpc, mips and sparc use another one).

#[cfg(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
))]
mod dir {
    pub const READ: u64 = 2;
    pub const WRITE: u64 = 4;
    pub const SHIFT: u64 = 29;
}

#[cfg(not(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
mod dir {
    pub const READ: u64 = 2;
    pub const WRITE: u64 = 1;
    pub const SHIFT: u64 = 30;
}

/// _IOC(dir, BTRFS_IOCTL_MAGIC, nr, size)
const fn btrfs_ioc(dir: u64, nr: u64, size: u64) -> u64 {
    (dir << dir::SHIFT) | (size << 16) | (0x94 << 8) | nr
}

/// _IOWR(BTRFS_IOCTL_MAGIC, 17, struct btrfs_ioctl_search_args)
pub const TREE_SEARCH: u64 = btrfs_ioc(dir::READ | dir::WRITE, 17, 4096);
/// _IOWR(BTRFS_IOCTL_MAGIC, 18, struct btrfs_ioctl_ino_lookup_args)
pub const INO_LOOKUP: u64 = btrfs_ioc(dir::READ | dir::WRITE, 18, 4096);
/// _IOR(BTRFS_IOCTL_MAGIC, 31, struct btrfs_ioctl_fs_info_args)
pub const FS_INFO: u64 = btrfs_ioc(dir::READ, 31, 1024);
