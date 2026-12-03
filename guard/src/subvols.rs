//! Subvolumes of a btrfs file system and their paths.
//!
//! The list comes from the root tree (BTRFS_IOC_TREE_SEARCH), so it
//! does not depend on what is mounted.  In the initrd /sysroot is the
//! booted snapshot, and /.snapshots is not mounted yet.

use std::collections::HashMap;
use std::error::Error;
use std::os::fd::RawFd;

use crate::ioctl;

const ROOT_TREE_OBJECTID: u64 = 1;
const FS_TREE_OBJECTID: u64 = 5;
const FIRST_FREE_OBJECTID: u64 = 256;
const ROOT_BACKREF_KEY: u32 = 144;

const SEARCH_KEY_SIZE: usize = 104;
const SEARCH_HEADER_SIZE: usize = 32;
const ROOT_REF_SIZE: usize = 18;

fn le_u64(b: &[u8], pos: usize) -> u64 {
    u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap())
}

fn ne_u32(b: &[u8], pos: usize) -> u32 {
    u32::from_ne_bytes(b[pos..pos + 4].try_into().unwrap())
}

fn ne_u64(b: &[u8], pos: usize) -> u64 {
    u64::from_ne_bytes(b[pos..pos + 8].try_into().unwrap())
}

/// A subvolume, from its ROOT_BACKREF item
struct Backref {
    parent: u64,
    dirid: u64,
    name: String,
}

/// All the ROOT_BACKREF items of the root tree: subvolume id ->
/// parent subvolume, directory in the parent, and name.
fn backrefs(fd: RawFd) -> Result<HashMap<u64, Backref>, Box<dyn Error>> {
    let mut refs = HashMap::new();
    // The search starts at this key, and the key range is ordered by
    // (objectid, type, offset): items of other types come back too
    let mut min_objectid = FIRST_FREE_OBJECTID;
    let mut min_type = ROOT_BACKREF_KEY;
    let mut min_offset = 0u64;

    loop {
        // struct btrfs_ioctl_search_args: the key, then the items
        let mut args = vec![0u64; 4096 / 8];
        let key = unsafe { std::slice::from_raw_parts_mut(args.as_mut_ptr().cast::<u8>(), 4096) };
        key[0..8].copy_from_slice(&ROOT_TREE_OBJECTID.to_ne_bytes()); // tree_id
        key[8..16].copy_from_slice(&min_objectid.to_ne_bytes());
        key[16..24].copy_from_slice(&u64::MAX.to_ne_bytes()); // max_objectid
        key[24..32].copy_from_slice(&min_offset.to_ne_bytes());
        key[32..40].copy_from_slice(&u64::MAX.to_ne_bytes()); // max_offset
        key[48..56].copy_from_slice(&u64::MAX.to_ne_bytes()); // max_transid
        key[56..60].copy_from_slice(&min_type.to_ne_bytes()); // min_type
        key[60..64].copy_from_slice(&ROOT_BACKREF_KEY.to_ne_bytes()); // max_type
        key[64..68].copy_from_slice(&u32::MAX.to_ne_bytes()); // nr_items

        let ret = unsafe { libc::ioctl(fd, ioctl::TREE_SEARCH as _, args.as_mut_ptr()) };
        if ret < 0 {
            return Err(format!("tree search: {}", std::io::Error::last_os_error()).into());
        }
        let buf = unsafe { std::slice::from_raw_parts(args.as_ptr().cast::<u8>(), 4096) };
        let nr_items = ne_u32(buf, 64);
        if nr_items == 0 {
            return Ok(refs);
        }

        let mut pos = SEARCH_KEY_SIZE;
        let (mut last_objectid, mut last_type, mut last_offset) = (0, 0, 0);
        for _ in 0..nr_items {
            let objectid = ne_u64(buf, pos + 8);
            let offset = ne_u64(buf, pos + 16);
            let item_type = ne_u32(buf, pos + 24);
            let len = ne_u32(buf, pos + 28) as usize;
            let data = &buf[pos + SEARCH_HEADER_SIZE..pos + SEARCH_HEADER_SIZE + len];
            pos += SEARCH_HEADER_SIZE + len;
            (last_objectid, last_type, last_offset) = (objectid, item_type, offset);

            // The key range can include other item types
            if item_type != ROOT_BACKREF_KEY || len < ROOT_REF_SIZE {
                continue;
            }
            let name_len = u16::from_le_bytes([data[16], data[17]]) as usize;
            let name = &data[ROOT_REF_SIZE..(ROOT_REF_SIZE + name_len).min(len)];
            refs.insert(
                objectid,
                Backref {
                    parent: offset,
                    dirid: le_u64(data, 0),
                    name: String::from_utf8_lossy(name).into_owned(),
                },
            );
        }

        // Continue right after the last item, with its type.  Starting
        // before it returns the same items again, forever
        if last_type < ROOT_BACKREF_KEY {
            // The ROOT_BACKREF of this subvolume is still to come
            (min_objectid, min_type, min_offset) = (last_objectid, ROOT_BACKREF_KEY, 0);
        } else if last_type == ROOT_BACKREF_KEY && last_offset < u64::MAX {
            (min_objectid, min_type, min_offset) =
                (last_objectid, ROOT_BACKREF_KEY, last_offset + 1);
        } else if last_objectid < u64::MAX {
            // Past the ROOT_BACKREF items of this subvolume
            (min_objectid, min_type, min_offset) = (last_objectid + 1, 0, 0);
        } else {
            return Ok(refs);
        }
    }
}

/// Path of the directory `dirid` inside the subvolume `tree`, with a
/// trailing "/" (empty for the root directory of the subvolume).
fn ino_path(fd: RawFd, tree: u64, dirid: u64) -> Result<String, Box<dyn Error>> {
    let mut args = [0u64; 512];
    args[0] = tree;
    args[1] = dirid;
    let ret = unsafe { libc::ioctl(fd, ioctl::INO_LOOKUP as _, args.as_mut_ptr()) };
    if ret < 0 {
        return Err(format!("inode lookup: {}", std::io::Error::last_os_error()).into());
    }
    let bytes = unsafe { std::slice::from_raw_parts(args.as_ptr().cast::<u8>().add(16), 4080) };
    let len = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    Ok(String::from_utf8_lossy(&bytes[..len]).into_owned())
}

/// Path of every subvolume, from the top of the file system (for
/// example "@/.snapshots/34/snapshot").  `fd` is any directory of the
/// file system.
pub fn paths(fd: RawFd) -> Result<HashMap<u64, String>, Box<dyn Error>> {
    let refs = backrefs(fd)?;
    let mut paths: HashMap<u64, String> = HashMap::new();
    for &id in refs.keys() {
        // Walk up to the top, then build the path down
        let mut chain = vec![id];
        let mut cur = id;
        while let Some(r) = refs.get(&cur) {
            if r.parent == FS_TREE_OBJECTID || chain.len() > refs.len() {
                break;
            }
            cur = r.parent;
            chain.push(cur);
        }
        let mut path = String::new();
        for &sub in chain.iter().rev() {
            let r = &refs[&sub];
            if !path.is_empty() {
                path.push('/');
            }
            if r.dirid != FIRST_FREE_OBJECTID {
                path.push_str(ino_path(fd, r.parent, r.dirid)?.trim_end_matches('/'));
                path.push('/');
            }
            path.push_str(&r.name);
        }
        paths.insert(id, path);
    }
    Ok(paths)
}

/// Snapshot number of a path like "<prefix>.snapshots/<N>/snapshot".
pub fn snapshot_number(path: &str) -> Option<u32> {
    let rest = path.strip_suffix("/snapshot")?;
    let (prefix, number) = rest.rsplit_once('/')?;
    if prefix != ".snapshots" && !prefix.ends_with("/.snapshots") {
        return None;
    }
    number.parse().ok()
}
