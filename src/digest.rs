//! Canonical digest of a subvolume tree.
//!
//! Every item of the subvolume tree is serialized in key order, without
//! the fields that can change while the content does not: transids,
//! generations, disk addresses (balance moves extents) and atime.  File
//! data is not read: each regular extent
//! contributes the data checksums that btrfs keeps in the csum tree, so
//! with a cryptographic checksum type the digest transitively covers the
//! content, and btrfs itself rejects any read whose data does not match
//! those checksums.

use std::collections::HashSet;
use std::io;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

use openssl::sha::Sha256;

use crate::btrfs::{self, FsInfo, Item, Key, TreeSearch, le_u16, le_u32, le_u64};

const FORMAT: &[u8] = b"subvol-digest v2";

// Sizes of the packed on-disk structures
const INODE_ITEM_SIZE: usize = 160;
const INODE_REF_SIZE: usize = 10;
const INODE_EXTREF_SIZE: usize = 18;
const DIR_ITEM_SIZE: usize = 30;
const FILE_EXTENT_INLINE_DATA: usize = 21;
const FILE_EXTENT_ITEM_SIZE: usize = 53;
const LEAF_HEADER_SIZE: u32 = 101;
const ITEM_HEADER_SIZE: u32 = 25;

#[derive(Default)]
pub struct Stats {
    pub items: u64,
    pub inodes: u64,
    pub extents: u64,
    pub inline_extents: u64,
    pub csum_bytes: u64,
    pub data_bytes: u64,
    pub uncovered_bytes: u64,
    pub uncovered_inodes: Vec<u64>,
    pub other_items: u64,
    pub stream_bytes: u64,
    pub tree_ioctls: u64,
    pub csum_ioctls: u64,
    pub csum_hits: u64,
    pub csum_misses: u64,
    pub csum_time: Duration,
    pub hash_time: Duration,
}

/// Buffered, length-prefixed serialization into SHA-256.
struct Stream {
    hasher: Sha256,
    buf: Vec<u8>,
    total: u64,
    time: Duration,
}

impl Stream {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            buf: Vec::with_capacity(128 * 1024),
            total: 0,
            time: Duration::ZERO,
        }
    }

    fn flush(&mut self) {
        let start = Instant::now();
        self.hasher.update(&self.buf);
        self.time += start.elapsed();
        self.total += self.buf.len() as u64;
        self.buf.clear();
    }

    fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
        if self.buf.len() >= 64 * 1024 {
            self.flush();
        }
    }

    fn u8(&mut self, v: u8) {
        self.raw(&[v]);
    }

    fn u16(&mut self, v: u16) {
        self.raw(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.raw(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.raw(&v.to_le_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.raw(b);
    }

    fn key(&mut self, tag: u8, key: &Key) {
        self.u8(tag);
        self.u64(key.objectid);
        self.u32(key.ty);
        self.u64(key.offset);
    }

    fn finish(&mut self) -> [u8; 32] {
        self.flush();
        self.hasher.clone().finish()
    }
}

/// Reads data checksums of a logical range from the csum tree.  Every
/// search reads ahead `window` bytes of disk: files written together
/// are laid out together, so the next extents are usually already
/// cached.
struct CsumReader {
    search: TreeSearch,
    csum_size: usize,
    sectorsize: u64,
    // A csum item can not start further than this before the range and
    // still cover it
    lookbehind: u64,
    window: u64,
    // Checksums of the sectors of [cache_start, cache_end), and whether
    // each one has a checksum at all
    cache_start: u64,
    cache_end: u64,
    cache: Vec<u8>,
    present: Vec<bool>,
    hits: u64,
    misses: u64,
}

impl CsumReader {
    fn new(fd: RawFd, info: &FsInfo, window: u64) -> Self {
        let per_item = (info.nodesize - LEAF_HEADER_SIZE - ITEM_HEADER_SIZE) / info.csum_size as u32;
        Self {
            search: TreeSearch::new(fd),
            csum_size: info.csum_size as usize,
            sectorsize: info.sectorsize as u64,
            lookbehind: per_item as u64 * info.sectorsize as u64,
            window,
            cache_start: 0,
            cache_end: 0,
            cache: Vec::new(),
            present: Vec::new(),
            hits: 0,
            misses: 0,
        }
    }

    fn fill(&mut self, start: u64, end: u64) -> io::Result<()> {
        let (cs, ss) = (self.csum_size, self.sectorsize);
        let sectors = ((end - start) / ss) as usize;
        self.cache.clear();
        self.cache.resize(sectors * cs, 0);
        self.present.clear();
        self.present.resize(sectors, false);
        self.cache_start = start;
        self.cache_end = end;

        let min = Key {
            objectid: btrfs::EXTENT_CSUM_OBJECTID,
            ty: btrfs::EXTENT_CSUM_KEY,
            offset: start.saturating_sub(self.lookbehind),
        };
        let max = Key { offset: end - 1, ..min };
        let (cache, present) = (&mut self.cache, &mut self.present);
        self.search.search(btrfs::CSUM_TREE_OBJECTID, min, max, |item| {
            let item_start = item.key.offset;
            let item_end = item_start + (item.data.len() / cs) as u64 * ss;
            let lo = item_start.max(start);
            let hi = item_end.min(end);
            if lo < hi {
                let src = ((lo - item_start) / ss) as usize;
                let dst = ((lo - start) / ss) as usize;
                let n = ((hi - lo) / ss) as usize;
                cache[dst * cs..(dst + n) * cs].copy_from_slice(&item.data[src * cs..(src + n) * cs]);
                present[dst..dst + n].fill(true);
            }
            Ok(())
        })
    }

    /// Fills `out` with the checksums of every sector of [start,
    /// start+len), zero for sectors without checksum.  Returns the
    /// number of sectors without checksum.
    fn read(&mut self, start: u64, len: u64, out: &mut Vec<u8>) -> io::Result<u64> {
        let (cs, ss) = (self.csum_size, self.sectorsize);
        let end = start + len.div_ceil(ss) * ss;
        if start < self.cache_start || end > self.cache_end {
            self.misses += 1;
            self.fill(start, end.max(start + self.window))?;
        } else {
            self.hits += 1;
        }
        let first = ((start - self.cache_start) / ss) as usize;
        let last = ((end - self.cache_start) / ss) as usize;
        out.clear();
        out.extend_from_slice(&self.cache[first * cs..last * cs]);
        Ok(self.present[first..last].iter().filter(|p| !**p).count() as u64)
    }
}

fn truncated(key: &Key) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("truncated item {key:?}"))
}

struct Walker {
    stream: Stream,
    csums: CsumReader,
    csum_buf: Vec<u8>,
    stats: Stats,
    inode: u64,
    inode_flags: u64,
    // Inodes left out of the digest (--exclude)
    excluded: HashSet<u64>,
    // Kept entries of the current directory item: (start, end of the
    // name).  Reused, to avoid an allocation per item
    dir_entries: Vec<(usize, usize)>,
}

impl Walker {
    fn item(&mut self, item: &Item) -> io::Result<()> {
        self.stats.items += 1;
        // Every item of an excluded inode: its inode item, references,
        // extended attributes, extents, and its own directory entries
        if self.excluded.contains(&item.key.objectid) {
            return Ok(());
        }
        match item.key.ty {
            btrfs::INODE_ITEM_KEY => self.inode_item(item),
            btrfs::INODE_REF_KEY => self.inode_ref(item),
            btrfs::INODE_EXTREF_KEY => self.inode_extref(item),
            btrfs::XATTR_ITEM_KEY | btrfs::DIR_ITEM_KEY | btrfs::DIR_INDEX_KEY => self.dir_item(item),
            btrfs::EXTENT_DATA_KEY => self.extent_data(item),
            // Transient, pending deletion of an unlinked inode
            btrfs::ORPHAN_ITEM_KEY => Ok(()),
            // Verity descriptors and Merkle tree, and anything newer
            _ => {
                self.stats.other_items += 1;
                self.stream.key(b'Z', &item.key);
                self.stream.bytes(item.data);
                Ok(())
            }
        }
    }

    fn inode_item(&mut self, item: &Item) -> io::Result<()> {
        let d = item.data;
        if d.len() < INODE_ITEM_SIZE {
            return Err(truncated(&item.key));
        }
        self.stats.inodes += 1;
        self.inode = item.key.objectid;
        self.inode_flags = le_u64(d, 64);

        let s = &mut self.stream;
        s.key(b'I', &item.key);
        s.u64(le_u64(d, 16)); // size
        s.u32(le_u32(d, 40)); // nlink
        s.u32(le_u32(d, 44)); // uid
        s.u32(le_u32(d, 48)); // gid
        s.u32(le_u32(d, 52)); // mode
        s.u64(le_u64(d, 56)); // rdev
        s.u64(self.inode_flags);
        // The kernel increases sequence on every change, and userspace
        // cannot set it: a change that is reverted, even with a forged
        // ctime, still changes the digest
        s.u64(le_u64(d, 72)); // sequence
        s.raw(&d[124..160]); // ctime, mtime, otime (not atime)
        Ok(())
    }

    fn inode_ref(&mut self, item: &Item) -> io::Result<()> {
        // key.offset is the parent directory
        self.stream.key(b'R', &item.key);
        let d = item.data;
        let mut pos = 0;
        while pos < d.len() {
            if pos + INODE_REF_SIZE > d.len() {
                return Err(truncated(&item.key));
            }
            let name_len = le_u16(d, pos + 8) as usize;
            let name = d.get(pos + INODE_REF_SIZE..pos + INODE_REF_SIZE + name_len).ok_or_else(|| truncated(&item.key))?;
            self.stream.bytes(name);
            pos += INODE_REF_SIZE + name_len;
        }
        Ok(())
    }

    fn inode_extref(&mut self, item: &Item) -> io::Result<()> {
        // key.offset is a hash of parent and name
        self.stream.key(b'E', &item.key);
        let d = item.data;
        let mut pos = 0;
        while pos < d.len() {
            if pos + INODE_EXTREF_SIZE > d.len() {
                return Err(truncated(&item.key));
            }
            let name_len = le_u16(d, pos + 16) as usize;
            let name = d.get(pos + INODE_EXTREF_SIZE..pos + INODE_EXTREF_SIZE + name_len).ok_or_else(|| truncated(&item.key))?;
            self.stream.u64(le_u64(d, pos)); // parent
            self.stream.bytes(name);
            pos += INODE_EXTREF_SIZE + name_len;
        }
        Ok(())
    }

    fn dir_item(&mut self, item: &Item) -> io::Result<()> {
        // Several entries can share an item when their name hashes
        // collide.  Everything but the transid is significant: the
        // location decides which inode (or subvolume) a lookup reaches.
        let d = item.data;
        let mut entries = std::mem::take(&mut self.dir_entries);
        entries.clear();
        let mut pos = 0;
        while pos < d.len() {
            if pos + DIR_ITEM_SIZE > d.len() {
                return Err(truncated(&item.key));
            }
            let data_len = le_u16(d, pos + 25) as usize;
            let name_len = le_u16(d, pos + 27) as usize;
            let end = pos + DIR_ITEM_SIZE + name_len + data_len;
            if end > d.len() {
                return Err(truncated(&item.key));
            }
            // An entry of an excluded inode is left out too
            let location = le_u64(d, pos);
            let to_inode = u32::from(d[pos + 8]) == btrfs::INODE_ITEM_KEY;
            if !(to_inode && self.excluded.contains(&location)) {
                entries.push((pos, pos + DIR_ITEM_SIZE + name_len));
            }
            pos = end;
        }
        // Nothing left: leave out the item, so the digest does not
        // depend on the excluded directory
        if entries.is_empty() {
            self.dir_entries = entries;
            return Ok(());
        }

        self.stream.key(b'D', &item.key);
        for &(pos, name_end) in &entries {
            let data_len = le_u16(d, pos + 25) as usize;
            let s = &mut self.stream;
            s.u64(le_u64(d, pos)); // location objectid
            s.u8(d[pos + 8]); // location type
            s.u64(le_u64(d, pos + 9)); // location offset
            s.u8(d[pos + 29]); // file type
            s.bytes(&d[pos + DIR_ITEM_SIZE..name_end]);
            s.bytes(&d[name_end..name_end + data_len]); // xattr value
        }
        self.dir_entries = entries;
        Ok(())
    }

    fn extent_data(&mut self, item: &Item) -> io::Result<()> {
        // key.offset is the file offset
        let d = item.data;
        if d.len() < FILE_EXTENT_INLINE_DATA {
            return Err(truncated(&item.key));
        }
        let compression = d[16];
        let ty = d[20];
        self.stats.extents += 1;

        let s = &mut self.stream;
        s.key(b'F', &item.key);
        s.u64(le_u64(d, 8)); // ram_bytes
        s.u8(compression);
        s.u8(d[17]); // encryption
        s.u16(le_u16(d, 18)); // other_encoding
        s.u8(ty);

        if ty == btrfs::FILE_EXTENT_INLINE {
            // Data lives in the leaf, covered by the item itself
            self.stats.inline_extents += 1;
            s.bytes(&d[FILE_EXTENT_INLINE_DATA..]);
            return Ok(());
        }
        if d.len() < FILE_EXTENT_ITEM_SIZE {
            return Err(truncated(&item.key));
        }
        let disk_bytenr = le_u64(d, 21);
        let disk_num_bytes = le_u64(d, 29);
        let offset = le_u64(d, 37);
        let num_bytes = le_u64(d, 45);
        s.u64(disk_num_bytes);
        s.u64(offset);
        s.u64(num_bytes);

        // Holes and preallocated extents read as zeroes
        if disk_bytenr == 0 || ty == btrfs::FILE_EXTENT_PREALLOC {
            return Ok(());
        }

        // Compressed extents are checksummed as stored, and a file
        // extent can reference only part of the disk extent
        let (start, len) = if compression != 0 {
            (disk_bytenr, disk_num_bytes)
        } else {
            (disk_bytenr + offset, num_bytes)
        };
        self.stats.data_bytes += num_bytes;

        let nodatasum = self.inode == item.key.objectid && self.inode_flags & btrfs::INODE_NODATASUM != 0;
        let missing = if nodatasum {
            self.csum_buf.clear();
            len.div_ceil(self.csums.sectorsize)
        } else {
            let t = Instant::now();
            let missing = self.csums.read(start, len, &mut self.csum_buf)?;
            self.stats.csum_time += t.elapsed();
            missing
        };
        self.stats.csum_bytes += self.csum_buf.len() as u64;
        self.stream.bytes(&self.csum_buf);
        self.stream.u64(missing);
        if missing > 0 {
            self.stats.uncovered_bytes += missing * self.csums.sectorsize;
            if self.stats.uncovered_inodes.last() != Some(&item.key.objectid) {
                self.stats.uncovered_inodes.push(item.key.objectid);
            }
        }
        Ok(())
    }
}

/// `window` is how many bytes of disk each checksum search reads ahead.
/// The inodes in `excluded` are left out of the digest.
pub fn digest(
    fd: RawFd,
    info: &FsInfo,
    tree_id: u64,
    window: u64,
    excluded: HashSet<u64>,
) -> io::Result<([u8; 32], Stats)> {
    let mut walker = Walker {
        stream: Stream::new(),
        csums: CsumReader::new(fd, info, window),
        csum_buf: Vec::new(),
        stats: Stats::default(),
        inode: 0,
        inode_flags: 0,
        excluded,
        dir_entries: Vec::new(),
    };
    walker.stream.bytes(FORMAT);
    walker.stream.u16(info.csum_type);
    walker.stream.u32(info.sectorsize);

    let mut search = TreeSearch::new(fd);
    search.search(tree_id, Key::MIN, Key::MAX, |item| walker.item(item))?;

    let hash = walker.stream.finish();
    let stats = &mut walker.stats;
    stats.stream_bytes = walker.stream.total;
    stats.hash_time = walker.stream.time;
    stats.tree_ioctls = search.ioctls;
    stats.csum_ioctls = walker.csums.search.ioctls;
    stats.csum_hits = walker.csums.hits;
    stats.csum_misses = walker.csums.misses;
    Ok((hash, walker.stats))
}
