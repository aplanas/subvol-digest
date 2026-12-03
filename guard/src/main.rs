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
use libbpf_rs::{MapCore, MapFlags, MapHandle, RingBufferBuilder};

mod ioctl;
mod subvols;

mod skel {
    include!(concat!(env!("OUT_DIR"), "/guard.skel.rs"));
}

use skel::GuardSkelBuilder;

/// Protect btrfs subvolumes and block devices with BPF LSM
#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// Protect the booted snapshot and the older snapshots
    #[arg(long)]
    root: bool,

    /// Protect the block devices under the root file system: all the
    /// devices of the file system (btrfs RAID too), and the devices
    /// under them (for example dm-crypt, LVM or MD RAID), and the whole
    /// disk of each partition.  This refuses LUKS header changes too
    #[arg(long)]
    root_devices: bool,

    /// Protect the /etc of the snapshots older than the booted one
    #[arg(long)]
    etc: bool,

    /// Protect this subvolume (path to its root directory)
    #[arg(long, value_name = "PATH")]
    subvol: Vec<PathBuf>,

    /// Protect this block device
    #[arg(long, value_name = "PATH")]
    device: Vec<PathBuf>,

    /// Root of the system to protect (/sysroot in the initrd)
    #[arg(long, value_name = "DIR", default_value = "/")]
    sysroot: PathBuf,

    /// Pin the BPF links in this bpffs directory and exit.  The
    /// protection stays after the program ends, also after switch-root
    #[arg(long, value_name = "DIR")]
    pin: Option<PathBuf>,
}

const EVENT_SETFLAGS: u32 = 1;
const EVENT_BLKOPEN: u32 = 2;
const EVENT_WRITE: u32 = 3;
const EVENT_GUARD: u32 = 4;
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

/// fsid of the btrfs file system that contains `path`.  The kernel
/// copies it to the super block (s_uuid), where the BPF programs read
/// it.
fn fsid(path: &Path) -> Result<[u8; 16], Box<dyn Error>> {
    let dir = File::open(path)?;
    let mut args = [0u8; 1024];
    let ret = unsafe { libc::ioctl(dir.as_raw_fd(), ioctl::FS_INFO as _, args.as_mut_ptr()) };
    if ret < 0 {
        return Err(format!("{}: {}", path.display(), std::io::Error::last_os_error()).into());
    }
    let mut fsid = [0u8; 16];
    fsid.copy_from_slice(&args[16..32]);
    Ok(fsid)
}

const BTRFS_FIRST_FREE_OBJECTID: u64 = 256;

/// Id of the subvolume whose root directory is `path`.
fn subvol_id(path: &Path) -> Result<u64, Box<dyn Error>> {
    let dir = File::open(path)?;
    let mut args = [0u64; 512];
    args[1] = BTRFS_FIRST_FREE_OBJECTID;
    let ret = unsafe { libc::ioctl(dir.as_raw_fd(), ioctl::INO_LOOKUP as _, args.as_mut_ptr()) };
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

/// Block device mounted on `mount_point`, from /proc/self/mountinfo.
fn mount_device(mount_point: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mount_point = fs::canonicalize(mount_point)?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        if fields.get(4).map(Path::new) != Some(mount_point.as_path()) {
            continue;
        }
        // After the "-" separator: fstype, source
        if let Some(sep) = fields.iter().position(|f| *f == "-")
            && let Some(source) = fields.get(sep + 2)
        {
            return Ok(fs::canonicalize(source)?);
        }
    }
    Err(format!(
        "no mount on {} in /proc/self/mountinfo",
        mount_point.display()
    )
    .into())
}

/// The device and the devices under it (for example, the partition
/// under a dm-crypt device), from /sys/class/block/<name>/slaves.
fn device_stack(device: &Path) -> Vec<PathBuf> {
    let mut devices = vec![device.to_path_buf()];
    let Some(name) = device.file_name() else {
        return devices;
    };
    let sys = Path::new("/sys/class/block").join(name);
    if let Ok(entries) = fs::read_dir(sys.join("slaves")) {
        for entry in entries.flatten() {
            devices.extend(device_stack(&Path::new("/dev").join(entry.file_name())));
        }
    }
    // A partition: protect the whole disk too, or a write at the offset
    // of the partition changes it.  In sysfs the disk is the parent
    // directory of the partition
    if sys.join("partition").exists()
        && let Ok(real) = fs::canonicalize(&sys)
        && let Some(disk) = real.parent().and_then(Path::file_name)
    {
        devices.push(Path::new("/dev").join(disk));
    }
    devices
}

/// All the block devices of the btrfs file system mounted on
/// `mount_point`, and the devices under them.  A btrfs file system can
/// have more devices (btrfs RAID), and /proc/self/mountinfo shows only
/// one of them.  The list is in /sys/fs/btrfs/<fsid>/devices.
fn root_devices(mount_point: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let mut members = Vec::new();
    let f = fsid(mount_point)?;
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        hex(&f[0..4]),
        hex(&f[4..6]),
        hex(&f[6..8]),
        hex(&f[8..10]),
        hex(&f[10..16])
    );
    if let Ok(entries) = fs::read_dir(Path::new("/sys/fs/btrfs").join(uuid).join("devices")) {
        for entry in entries.flatten() {
            members.push(Path::new("/dev").join(entry.file_name()));
        }
    }
    if members.is_empty() {
        members.push(mount_device(mount_point)?);
    }

    let mut devices = Vec::new();
    for member in members {
        for device in device_stack(&member) {
            if !devices.contains(&device) {
                devices.push(device);
            }
        }
    }
    Ok(devices)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
        EVENT_GUARD => {
            let what = match event.flags {
                1 => "remove or rename the pinned links".to_string(),
                2 => "unmount the bpffs of the pinned links".to_string(),
                3 => format!("bpf command {}", event.dev),
                _ => "change the guard".to_string(),
            };
            println!("{result}: {what} by {comm} ({})", event.pid);
        }
        _ => {}
    }
    0
}

fn run(cli: &Cli) -> Result<(), Box<dyn Error>> {
    // Cannot become writable, and the files cannot change
    let mut readonly: Vec<(SubvolKey, String)> = Vec::new();
    // The files cannot change
    let mut protected: Vec<(SubvolKey, String)> = Vec::new();
    let mut devices = Vec::new();

    if cli.root || cli.etc {
        let dir = File::open(&cli.sysroot)?;
        let fsid = fsid(&cli.sysroot)?;
        let booted_id = subvol_id(&cli.sysroot)?;
        let paths = subvols::paths(dir.as_raw_fd())?;
        let booted_path = paths.get(&booted_id).cloned().unwrap_or_default();
        let booted = subvols::snapshot_number(&booted_path);
        let key = |subvol| SubvolKey { fsid, subvol };

        if cli.root {
            readonly.push((key(booted_id), booted_path.clone()));
        }

        // The snapshots older than the booted one, and their /etc.  The
        // newer snapshots are not protected: a transaction writes them
        let mut ids: Vec<&u64> = paths.keys().collect();
        ids.sort();
        match booted {
            Some(booted) => {
                for id in ids {
                    let path = &paths[id];
                    let (number, etc) = match path.strip_suffix("/etc") {
                        Some(snapshot) => (subvols::snapshot_number(snapshot), true),
                        None => (subvols::snapshot_number(path), false),
                    };
                    let older = number.is_some_and(|n| n < booted);
                    if older && ((etc && cli.etc) || (!etc && cli.root)) {
                        protected.push((key(*id), path.clone()));
                    }
                }
            }
            None => eprintln!(
                "warning: {booted_path} is not a snapshot, the older snapshots are not protected"
            ),
        }
    }
    if cli.root_devices {
        devices.extend(root_devices(&cli.sysroot)?);
    }
    for path in &cli.subvol {
        readonly.push((subvol_key(path)?, path.display().to_string()));
    }
    devices.extend(cli.device.iter().cloned());

    if readonly.is_empty() && protected.is_empty() && devices.is_empty() {
        return Err("nothing to protect (see --help)".into());
    }

    let mut object = MaybeUninit::uninit();
    let skel = GuardSkelBuilder::default().open(&mut object)?.load()?;

    for (key, label) in &readonly {
        skel.maps
            .readonly_subvols
            .update(&key.to_bytes(), &[1], MapFlags::ANY)?;
        skel.maps
            .protected_subvols
            .update(&key.to_bytes(), &[1], MapFlags::ANY)?;
        println!(
            "keep read-only subvolume {} of {} ({label})",
            key.subvol,
            key.fsid_string()
        );
    }
    for (key, label) in &protected {
        skel.maps
            .protected_subvols
            .update(&key.to_bytes(), &[1], MapFlags::ANY)?;
        println!(
            "protect files of subvolume {} of {} ({label})",
            key.subvol,
            key.fsid_string()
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

    // Self-protection: the directory of the pinned links, and its bpffs,
    // cannot be removed or unmounted
    if let Some(dir) = &cli.pin {
        fs::create_dir_all(dir)?;
        let meta = fs::metadata(dir)?;
        let dev = (libc::major(meta.dev()) << 20) | libc::minor(meta.dev());
        let mut guard_dir = [0u8; 16];
        guard_dir[..4].copy_from_slice(&dev.to_ne_bytes());
        guard_dir[8..].copy_from_slice(&meta.ino().to_ne_bytes());
        skel.maps
            .guard_dirs
            .update(&guard_dir, &[1], MapFlags::ANY)?;
        skel.maps
            .guard_fs
            .update(&dev.to_ne_bytes(), &[1], MapFlags::ANY)?;
    }

    // Nothing can change the maps from userspace anymore
    for map in [
        &skel.maps.readonly_subvols,
        &skel.maps.protected_subvols,
        &skel.maps.protected_devs,
        &skel.maps.guard_dirs,
        &skel.maps.guard_fs,
    ] {
        MapHandle::try_from(map)?.freeze()?;
    }

    // Pinned links stay after the program ends
    if let Some(dir) = &cli.pin {
        for prog in skel.object().progs_mut() {
            let mut link = prog.attach_lsm()?;
            let path = dir.join(prog.name());
            link.pin(&path)?;
            println!("pinned {}", path.display());
        }
        return Ok(());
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
