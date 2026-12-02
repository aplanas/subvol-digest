//! subvol-guard: protect btrfs snapshots at runtime with BPF LSM.
//!
//! It refuses to make a protected subvolume writable again, and to open
//! a protected block device for writing.  It prints one line for each
//! event, and runs until it is killed.  When the process ends, the
//! kernel removes the BPF programs.

use std::error::Error;
use std::fs::{self, File};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, RingBufferBuilder};

mod skel {
    include!(concat!(env!("OUT_DIR"), "/guard.skel.rs"));
}

use skel::GuardSkelBuilder;

/// Protect btrfs subvolumes and block devices with BPF LSM
#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// Protect the subvolume mounted on /, the older snapshots, and the
    /// block devices under /
    #[arg(long)]
    root: bool,

    /// Protect the /etc of the snapshots older than the booted one
    #[arg(long)]
    etc: bool,

    /// Protect this subvolume (path to its root directory)
    #[arg(long, value_name = "PATH")]
    subvol: Vec<PathBuf>,

    /// Protect this block device
    #[arg(long, value_name = "PATH")]
    device: Vec<PathBuf>,
}

const EVENT_SETFLAGS: u32 = 1;
const EVENT_BLKOPEN: u32 = 2;
const EVENT_WRITE: u32 = 3;
const SUBVOL_RDONLY: u64 = 1 << 1;

/// Event sent by the BPF programs (struct event in guard.bpf.c)
#[repr(C)]
#[derive(Clone, Copy)]
struct Event {
    kind: u32,
    pid: u32,
    subvol: u64,
    flags: u64,
    dev: u32,
    denied: u32,
    comm: [u8; 16],
}

/// Key of the subvolume maps (struct subvol_key in guard.bpf.c).
/// Subvolume ids are unique only inside one btrfs file system, so the
/// key has the fsid of the file system too.
struct SubvolKey {
    fsid: [u8; 16],
    subvol: u64,
}

impl SubvolKey {
    /// Bytes as the BPF map expects them: fsid, subvol
    fn to_bytes(&self) -> [u8; 24] {
        let mut bytes = [0u8; 24];
        bytes[..16].copy_from_slice(&self.fsid);
        bytes[16..].copy_from_slice(&self.subvol.to_ne_bytes());
        bytes
    }

    fn fsid_string(&self) -> String {
        self.fsid.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// _IOR(BTRFS_IOCTL_MAGIC, 31, struct btrfs_ioctl_fs_info_args)
const BTRFS_IOC_FS_INFO: libc::c_ulong = 0x8400_941F;

/// fsid of the btrfs file system that contains `path`.  The kernel
/// copies it to the super block (s_uuid), where the BPF programs read
/// it.
fn fsid(path: &Path) -> Result<[u8; 16], Box<dyn Error>> {
    let dir = File::open(path)?;
    let mut args = [0u8; 1024];
    let ret = unsafe { libc::ioctl(dir.as_raw_fd(), BTRFS_IOC_FS_INFO, args.as_mut_ptr()) };
    if ret < 0 {
        return Err(format!("{}: {}", path.display(), std::io::Error::last_os_error()).into());
    }
    let mut fsid = [0u8; 16];
    fsid.copy_from_slice(&args[16..32]);
    Ok(fsid)
}

/// _IOWR(BTRFS_IOCTL_MAGIC, 18, struct btrfs_ioctl_ino_lookup_args)
const BTRFS_IOC_INO_LOOKUP: libc::c_ulong = 0xD000_9412;
const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;

/// Id of the subvolume whose root directory is `path`.
fn subvol_id(path: &Path) -> Result<u64, Box<dyn Error>> {
    let dir = File::open(path)?;
    let mut args = [0u64; 512];
    args[1] = BTRFS_FIRST_FREE_OBJECTID;
    let ret = unsafe { libc::ioctl(dir.as_raw_fd(), BTRFS_IOC_INO_LOOKUP, args.as_mut_ptr()) };
    if ret < 0 {
        return Err(format!("{}: {}", path.display(), std::io::Error::last_os_error()).into());
    }
    Ok(args[0])
}

/// Map key of the subvolume whose root directory is `path`.
fn subvol_key(path: &Path) -> Result<SubvolKey, Box<dyn Error>> {
    Ok(SubvolKey {
        fsid: fsid(path)?,
        subvol: subvol_id(path)?,
    })
}

/// Kernel dev_t of a block device.
fn device_id(path: &Path) -> Result<u32, Box<dyn Error>> {
    let meta = fs::metadata(path)?;
    if !meta.file_type().is_block_device() {
        return Err(format!("{}: not a block device", path.display()).into());
    }
    let rdev = meta.rdev();
    let major = libc::major(rdev);
    let minor = libc::minor(rdev);
    Ok((major << 20) | minor)
}

/// Block device mounted on /, read from /proc/self/mountinfo.
fn root_device() -> Result<PathBuf, Box<dyn Error>> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.get(4) != Some(&"/") {
            continue;
        }
        // After the "-" separator: fstype, source
        if let Some(sep) = fields.iter().position(|f| *f == "-")
            && let Some(source) = fields.get(sep + 2)
        {
            return Ok(fs::canonicalize(source)?);
        }
    }
    Err("no mount on / in /proc/self/mountinfo".into())
}

/// Number of the booted snapshot: / is the subvolume
/// @/.snapshots/<N>/snapshot (field 4 of /proc/self/mountinfo).
fn booted_snapshot() -> Option<u32> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo").ok()?;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.get(4) != Some(&"/") {
            continue;
        }
        let root = fields.get(3)?;
        let number = root.strip_suffix("/snapshot")?.rsplit('/').next()?;
        return number.parse().ok();
    }
    None
}

/// Snapshots older than the booted one, as /.snapshots/<N>/snapshot.
/// The newer snapshots are not protected: a transaction writes them.
fn older_snapshots() -> Vec<PathBuf> {
    let Some(booted) = booted_snapshot() else {
        return Vec::new();
    };
    let mut snapshots = Vec::new();
    if let Ok(entries) = fs::read_dir("/.snapshots") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(number) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let path = entry.path().join("snapshot");
            if number < booted && path.is_dir() {
                snapshots.push(path);
            }
        }
    }
    snapshots.sort();
    snapshots
}

/// True if `path` is the root directory of a btrfs subvolume.
fn is_subvol_root(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.ino() == BTRFS_FIRST_FREE_OBJECTID)
}

/// The device and the devices under it (for example, the partition
/// under a dm-crypt device), from /sys/class/block/<name>/slaves.
fn device_stack(device: &Path) -> Vec<PathBuf> {
    let mut devices = vec![device.to_path_buf()];
    let Some(name) = device.file_name() else {
        return devices;
    };
    let slaves = Path::new("/sys/class/block").join(name).join("slaves");
    if let Ok(entries) = fs::read_dir(slaves) {
        for entry in entries.flatten() {
            devices.extend(device_stack(&Path::new("/dev").join(entry.file_name())));
        }
    }
    devices
}

fn print_event(data: &[u8]) -> i32 {
    if data.len() < size_of::<Event>() {
        return 0;
    }
    let event: Event = unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };
    let comm_len = event
        .comm
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(event.comm.len());
    let comm = String::from_utf8_lossy(&event.comm[..comm_len]);
    let result = if event.denied != 0 {
        "denied"
    } else {
        "allowed"
    };

    match event.kind {
        EVENT_SETFLAGS => {
            let ro = event.flags & SUBVOL_RDONLY != 0;
            println!(
                "{result}: set ro={ro} on subvolume {} by {comm} ({})",
                event.subvol, event.pid
            );
        }
        EVENT_BLKOPEN => {
            println!(
                "{result}: open block device {}:{} for writing by {comm} ({})",
                event.dev >> 20,
                event.dev & 0xfffff,
                event.pid
            );
        }
        EVENT_WRITE => {
            let op = match event.flags {
                1 => "open for writing",
                2 => "create",
                3 => "link",
                4 => "unlink",
                5 => "rename",
                6 => "change attributes",
                7 => "change extended attributes",
                _ => "change",
            };
            println!(
                "{result}: {op} in subvolume {} by {comm} ({})",
                event.subvol, event.pid
            );
        }
        _ => {}
    }
    0
}

fn run(cli: &Cli) -> Result<(), Box<dyn Error>> {
    // Cannot become writable, and the files cannot change
    let mut readonly = Vec::new();
    // The files cannot change
    let mut protected = Vec::new();
    let mut devices = Vec::new();

    if cli.root {
        readonly.push(PathBuf::from("/"));
        protected.extend(older_snapshots());
        devices.extend(device_stack(&root_device()?));
    }
    if cli.etc {
        for snapshot in older_snapshots() {
            let etc = snapshot.join("etc");
            if is_subvol_root(&etc) {
                protected.push(etc);
            }
        }
    }
    readonly.extend(cli.subvol.iter().cloned());
    devices.extend(cli.device.iter().cloned());

    if readonly.is_empty() && protected.is_empty() && devices.is_empty() {
        return Err("nothing to protect (see --help)".into());
    }

    let mut object = MaybeUninit::uninit();
    let skel = GuardSkelBuilder::default().open(&mut object)?.load()?;

    for path in &readonly {
        let key = subvol_key(path)?;
        skel.maps
            .readonly_subvols
            .update(&key.to_bytes(), &[1], MapFlags::ANY)?;
        skel.maps
            .protected_subvols
            .update(&key.to_bytes(), &[1], MapFlags::ANY)?;
        println!(
            "keep read-only subvolume {} of {} ({})",
            key.subvol,
            key.fsid_string(),
            path.display()
        );
    }
    for path in &protected {
        let key = subvol_key(path)?;
        skel.maps
            .protected_subvols
            .update(&key.to_bytes(), &[1], MapFlags::ANY)?;
        println!(
            "protect files of subvolume {} of {} ({})",
            key.subvol,
            key.fsid_string(),
            path.display()
        );
    }
    for path in &devices {
        let dev = device_id(path)?;
        skel.maps
            .protected_devs
            .update(&dev.to_ne_bytes(), &[1], MapFlags::ANY)?;
        println!(
            "protect block device {}:{} ({})",
            dev >> 20,
            dev & 0xfffff,
            path.display()
        );
    }

    let mut skel = skel;
    skel.attach()?;

    let mut builder = RingBufferBuilder::new();
    builder.add(&skel.maps.events, print_event)?;
    let ring = builder.build()?;

    println!("running");
    loop {
        ring.poll(Duration::from_secs(1))?;
    }
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
