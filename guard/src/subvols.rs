//! Subvolumes of a btrfs file system and their paths.
//!
//! The list comes from the root tree (BTRFS_IOC_TREE_SEARCH_V2), so it
//! does not depend on what is mounted.  In the initrd /sysroot is the
//! booted snapshot, and /.snapshots is not mounted yet.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::fd::RawFd;

use crate::btrfs::{self, Key};

/// A subvolume, from its ROOT_BACKREF item
struct Backref {
    parent: u64,
    dirid: u64,
    name: String,
}

/// All the ROOT_BACKREF items of the root tree: subvolume id ->
/// parent subvolume, directory in the parent, and name.
fn backrefs(fd: RawFd) -> io::Result<HashMap<u64, Backref>> {
    let mut refs = HashMap::new();
    let min = Key {
        objectid: btrfs::FIRST_FREE_OBJECTID,
        ty: btrfs::ROOT_BACKREF_KEY,
        offset: 0,
    };
    let max = Key {
        objectid: u64::MAX,
        ty: btrfs::ROOT_BACKREF_KEY,
        offset: u64::MAX,
    };
    btrfs::TreeSearch::new(fd).search(btrfs::ROOT_TREE_OBJECTID, min, max, |item| {
        // struct btrfs_root_ref: dirid, sequence, name_len, then the name.
        // The key range includes other item types too
        let data = item.data;
        if item.key.ty != btrfs::ROOT_BACKREF_KEY || data.len() < 18 {
            return Ok(());
        }
        let name_len = btrfs::le_u16(data, 16) as usize;
        let name = &data[18..(18 + name_len).min(data.len())];
        refs.insert(
            item.key.objectid,
            Backref {
                parent: item.key.offset,
                dirid: btrfs::le_u64(data, 0),
                name: String::from_utf8_lossy(name).into_owned(),
            },
        );
        Ok(())
    })?;
    Ok(refs)
}

/// Path of every subvolume, from the top of the file system (for
/// example "@/.snapshots/34/snapshot").  `fd` is any directory of the
/// file system.
pub fn paths(fd: RawFd) -> io::Result<BTreeMap<u64, String>> {
    let refs = backrefs(fd)?;
    let mut paths = BTreeMap::new();
    for &id in refs.keys() {
        // Walk up to the top, then build the path down
        let mut chain = vec![id];
        let mut cur = id;
        while let Some(r) = refs.get(&cur) {
            if r.parent == btrfs::FS_TREE_OBJECTID || chain.len() > refs.len() {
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
            if r.dirid != btrfs::FIRST_FREE_OBJECTID {
                let (_, dir) = btrfs::ino_lookup(fd, r.parent, r.dirid)?;
                path.push_str(dir.trim_end_matches('/'));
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
