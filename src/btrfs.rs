//! Minimal btrfs ioctl interface: tree search, subvolume and filesystem
//! information.  Layouts follow include/uapi/linux/btrfs.h and
//! btrfs_tree.h.  Ioctl structures are in CPU order, item payloads
//! returned by the tree search are on-disk (little endian).
//!
//! subvol-guard uses this file too, and each program uses only a part.
#![allow(dead_code)]

use std::io;
use std::os::fd::RawFd;

pub const ROOT_TREE_OBJECTID: u64 = 1;
pub const FS_TREE_OBJECTID: u64 = 5;
pub const FIRST_FREE_OBJECTID: u64 = 256;
pub const CSUM_TREE_OBJECTID: u64 = 7;
pub const EXTENT_CSUM_OBJECTID: u64 = -10i64 as u64;

pub const INODE_ITEM_KEY: u32 = 1;
pub const INODE_REF_KEY: u32 = 12;
pub const INODE_EXTREF_KEY: u32 = 13;
pub const XATTR_ITEM_KEY: u32 = 24;
pub const ORPHAN_ITEM_KEY: u32 = 48;
pub const DIR_ITEM_KEY: u32 = 84;
pub const DIR_INDEX_KEY: u32 = 96;
pub const EXTENT_DATA_KEY: u32 = 108;
pub const EXTENT_CSUM_KEY: u32 = 128;
pub const ROOT_BACKREF_KEY: u32 = 144;

pub const FILE_EXTENT_INLINE: u8 = 0;
pub const FILE_EXTENT_PREALLOC: u8 = 2;

pub const INODE_NODATASUM: u64 = 1 << 0;

pub const CSUM_TYPE_CRC32: u16 = 0;
pub const CSUM_TYPE_XXHASH: u16 = 1;
pub const CSUM_TYPE_SHA256: u16 = 2;
pub const CSUM_TYPE_BLAKE2: u16 = 3;

pub const SUBVOL_RDONLY: u64 = 1 << 1;
const FS_INFO_FLAG_CSUM_INFO: u64 = 1 << 0;

#[cfg(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
))]
mod ioc {
    pub const READ: u64 = 2;
    pub const WRITE: u64 = 4;
    pub const DIRSHIFT: u64 = 29;
}

#[cfg(not(any(
    target_arch = "powerpc",
    target_arch = "powerpc64",
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64"
)))]
mod ioc {
    pub const READ: u64 = 2;
    pub const WRITE: u64 = 1;
    pub const DIRSHIFT: u64 = 30;
}

const fn ioc(dir: u64, nr: u64, size: usize) -> u64 {
    (dir << ioc::DIRSHIFT) | ((size as u64) << 16) | (0x94 << 8) | nr
}

const SEARCH_HEADER_SIZE: usize = 32;
const SEARCH_ARGS_V2_SIZE: usize = 112;
const SEARCH_BUF_SIZE: usize = 256 * 1024;
// Largest item (nodesize is at most 64K) plus its search header
const SEARCH_MAX_ITEM: usize = 64 * 1024 + SEARCH_HEADER_SIZE;

const IOC_TREE_SEARCH_V2: u64 = ioc(ioc::READ | ioc::WRITE, 17, SEARCH_ARGS_V2_SIZE);
const IOC_INO_LOOKUP: u64 = ioc(ioc::READ | ioc::WRITE, 18, 4096);
const IOC_SUBVOL_GETFLAGS: u64 = ioc(ioc::READ, 25, 8);
const IOC_FS_INFO: u64 = ioc(ioc::READ, 31, 1024);

#[repr(C)]
#[derive(Default)]
struct SearchKey {
    tree_id: u64,
    min_objectid: u64,
    max_objectid: u64,
    min_offset: u64,
    max_offset: u64,
    min_transid: u64,
    max_transid: u64,
    min_type: u32,
    max_type: u32,
    nr_items: u32,
    unused: u32,
    unused1: u64,
    unused2: u64,
    unused3: u64,
    unused4: u64,
}

#[repr(C)]
struct SearchArgsV2 {
    key: SearchKey,
    buf_size: u64,
}

const _: () = assert!(std::mem::size_of::<SearchArgsV2>() == SEARCH_ARGS_V2_SIZE);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Key {
    pub objectid: u64,
    pub ty: u32,
    pub offset: u64,
}

impl Key {
    pub const MIN: Key = Key { objectid: 0, ty: 0, offset: 0 };
    pub const MAX: Key = Key { objectid: u64::MAX, ty: 255, offset: u64::MAX };

    fn next(self) -> Option<Key> {
        if self.offset < u64::MAX {
            Some(Key { offset: self.offset + 1, ..self })
        } else if self.ty < 255 {
            Some(Key { ty: self.ty + 1, offset: 0, ..self })
        } else if self.objectid < u64::MAX {
            Some(Key { objectid: self.objectid + 1, ty: 0, offset: 0 })
        } else {
            None
        }
    }
}

pub struct Item<'a> {
    pub key: Key,
    pub data: &'a [u8],
}

fn ioctl<T>(fd: RawFd, request: u64, arg: *mut T) -> io::Result<()> {
    if unsafe { libc::ioctl(fd, request as _, arg) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn ne_u32(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

fn ne_u64(b: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(b[at..at + 8].try_into().unwrap())
}

pub fn le_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}

pub fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

pub fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Iterates the items of a tree in key order with BTRFS_IOC_TREE_SEARCH_V2.
/// Needs CAP_SYS_ADMIN.
pub struct TreeSearch {
    fd: RawFd,
    // u64 keeps the ioctl header aligned
    buf: Vec<u64>,
    pub ioctls: u64,
}

impl TreeSearch {
    pub fn new(fd: RawFd) -> Self {
        Self {
            fd,
            buf: vec![0; (SEARCH_ARGS_V2_SIZE + SEARCH_BUF_SIZE) / 8],
            ioctls: 0,
        }
    }

    pub fn search<F>(&mut self, tree_id: u64, min: Key, max: Key, mut f: F) -> io::Result<()>
    where
        F: FnMut(&Item) -> io::Result<()>,
    {
        let mut cur = min;
        loop {
            let args = self.buf.as_mut_ptr().cast::<SearchArgsV2>();
            unsafe {
                (*args).key = SearchKey {
                    tree_id,
                    min_objectid: cur.objectid,
                    max_objectid: max.objectid,
                    min_type: cur.ty,
                    max_type: max.ty,
                    min_offset: cur.offset,
                    max_offset: max.offset,
                    min_transid: 0,
                    max_transid: u64::MAX,
                    nr_items: u32::MAX,
                    ..Default::default()
                };
                (*args).buf_size = SEARCH_BUF_SIZE as u64;
            }
            ioctl(self.fd, IOC_TREE_SEARCH_V2, args)?;
            self.ioctls += 1;

            let nr = unsafe { (*args).key.nr_items };
            if nr == 0 {
                return Ok(());
            }
            let buf = unsafe {
                std::slice::from_raw_parts(
                    self.buf.as_ptr().cast::<u8>().add(SEARCH_ARGS_V2_SIZE),
                    SEARCH_BUF_SIZE,
                )
            };
            let mut pos = 0;
            let mut last = cur;
            for _ in 0..nr {
                let h = &buf[pos..pos + SEARCH_HEADER_SIZE];
                let key = Key {
                    objectid: ne_u64(h, 8),
                    offset: ne_u64(h, 16),
                    ty: ne_u32(h, 24),
                };
                let len = ne_u32(h, 28) as usize;
                pos += SEARCH_HEADER_SIZE;
                f(&Item { key, data: &buf[pos..pos + len] })?;
                pos += len;
                last = key;
            }
            // The kernel only stops before the end of the range when the
            // next item does not fit, so a buffer with room for any item
            // means the range is exhausted, and saves an empty search
            if last >= max || pos + SEARCH_MAX_ITEM <= SEARCH_BUF_SIZE {
                return Ok(());
            }
            match last.next() {
                Some(k) => cur = k,
                None => return Ok(()),
            }
        }
    }
}

pub struct FsInfo {
    pub fsid: [u8; 16],
    pub nodesize: u32,
    pub sectorsize: u32,
    pub csum_type: u16,
    pub csum_size: u16,
}

pub fn fs_info(fd: RawFd) -> io::Result<FsInfo> {
    let mut args = [0u64; 128];
    args[6] = FS_INFO_FLAG_CSUM_INFO;
    ioctl(fd, IOC_FS_INFO, args.as_mut_ptr())?;
    let b: &[u8] = unsafe { std::slice::from_raw_parts(args.as_ptr().cast::<u8>(), 1024) };
    let mut info = FsInfo {
        fsid: b[16..32].try_into().unwrap(),
        nodesize: ne_u32(b, 32),
        sectorsize: ne_u32(b, 36),
        csum_type: u16::from_ne_bytes([b[44], b[45]]),
        csum_size: u16::from_ne_bytes([b[46], b[47]]),
    };
    // Kernels older than 5.5 do not report the checksum, and only
    // know crc32c
    if info.csum_size == 0 {
        info.csum_type = CSUM_TYPE_CRC32;
        info.csum_size = 4;
    }
    Ok(info)
}

/// BTRFS_IOC_INO_LOOKUP: the tree id, and the path of the inode
/// `objectid` inside the tree `tree` (0 is the tree of the open file).
/// The path of a directory ends with "/", and the path of the root
/// directory is empty.
pub fn ino_lookup(fd: RawFd, tree: u64, objectid: u64) -> io::Result<(u64, String)> {
    let mut args = [0u64; 512];
    args[0] = tree;
    args[1] = objectid;
    ioctl(fd, IOC_INO_LOOKUP, args.as_mut_ptr())?;
    let b: &[u8] = unsafe { std::slice::from_raw_parts(args.as_ptr().cast::<u8>().add(16), 4080) };
    let len = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    Ok((args[0], String::from_utf8_lossy(&b[..len]).into_owned()))
}

/// Tree id of the subvolume that contains the open file.
pub fn subvol_tree_id(fd: RawFd) -> io::Result<u64> {
    Ok(ino_lookup(fd, 0, FIRST_FREE_OBJECTID)?.0)
}

pub fn subvol_readonly(fd: RawFd) -> io::Result<bool> {
    let mut flags = 0u64;
    ioctl(fd, IOC_SUBVOL_GETFLAGS, &raw mut flags)?;
    Ok(flags & SUBVOL_RDONLY != 0)
}

pub fn csum_name(csum_type: u16) -> &'static str {
    match csum_type {
        CSUM_TYPE_CRC32 => "crc32c",
        CSUM_TYPE_XXHASH => "xxhash64",
        CSUM_TYPE_SHA256 => "sha256",
        CSUM_TYPE_BLAKE2 => "blake2b",
        _ => "unknown",
    }
}
