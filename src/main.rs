mod btrfs;
mod digest;

use std::collections::HashSet;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use clap::Parser;

/// Digest of the data and metadata of a btrfs subvolume, computed from
/// the filesystem metadata without reading file data
#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// Root of the subvolume
    path: PathBuf,

    /// Accept a non-cryptographic data checksum (crc32c, xxhash64)
    #[arg(long)]
    allow_weak_csum: bool,

    /// Accept file data without checksums (nodatasum or nodatacow)
    #[arg(long)]
    allow_uncovered: bool,

    /// Disk bytes of checksums each search reads ahead, in KiB
    #[arg(long, default_value_t = 1024)]
    window: u64,

    /// Print statistics to stderr
    #[arg(short, long)]
    verbose: bool,

    /// Leave this directory, and everything in it, out of the digest.
    /// The path is relative to the root of the subvolume.  A directory
    /// that does not exist is ignored
    #[arg(long, value_name = "DIR")]
    exclude: Vec<PathBuf>,
}

/// Inode numbers of `dir` and everything in it, in the same subvolume.
/// A nested subvolume has another device number, and is not followed.
/// The digest leaves out an inode everywhere, so a file with more than
/// one link (maybe outside `dir`) is refused.
fn subtree_inodes(dir: &Path, dev: u64, inodes: &mut HashSet<u64>) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.dev() != dev {
        return Ok(());
    }
    if !meta.is_dir() && meta.nlink() > 1 {
        return Err(std::io::Error::other(format!(
            "{} has {} hard links: it cannot be excluded",
            dir.display(),
            meta.nlink()
        )));
    }
    inodes.insert(meta.ino());
    if meta.is_dir() {
        for entry in fs::read_dir(dir)? {
            subtree_inodes(&entry?.path(), dev, inodes)?;
        }
    }
    Ok(())
}

fn run(cli: &Cli) -> Result<bool, String> {
    let fail = |e: std::io::Error| format!("{}: {e}", cli.path.display());

    let dir = File::open(&cli.path).map_err(fail)?;
    let fd = dir.as_raw_fd();
    let meta = dir.metadata().map_err(fail)?;
    if meta.ino() != btrfs::FIRST_FREE_OBJECTID {
        return Err(format!("{}: not the root of a btrfs subvolume", cli.path.display()));
    }

    let info = btrfs::fs_info(fd).map_err(fail)?;
    let csum = btrfs::csum_name(info.csum_type);
    let weak = matches!(info.csum_type, btrfs::CSUM_TYPE_CRC32 | btrfs::CSUM_TYPE_XXHASH);
    if weak && !cli.allow_weak_csum {
        return Err(format!("data checksum is {csum}, not cryptographic (see --allow-weak-csum)"));
    }
    if weak {
        eprintln!("warning: data checksum is {csum}, the digest does not protect file content");
    }

    let tree_id = btrfs::subvol_tree_id(fd).map_err(fail)?;
    if !btrfs::subvol_readonly(fd).map_err(fail)? {
        eprintln!("warning: subvolume is not read-only, the digest is only valid while it is not modified");
    }

    let mut excluded = HashSet::new();
    let dev = meta.dev();
    for path in &cli.exclude {
        let full = cli.path.join(path);
        if full.exists() {
            subtree_inodes(&full, dev, &mut excluded).map_err(|e| format!("{}: {e}", full.display()))?;
        }
    }

    let start = Instant::now();
    let (hash, stats) = digest::digest(fd, &info, tree_id, cli.window * 1024, excluded).map_err(fail)?;
    let elapsed = start.elapsed();

    if cli.verbose {
        eprintln!("tree id:         {tree_id}");
        eprintln!("checksum:        {csum} ({} bytes / {} bytes sector)", info.csum_size, info.sectorsize);
        eprintln!("items:           {}", stats.items);
        eprintln!("inodes:          {}", stats.inodes);
        eprintln!("other items:     {}", stats.other_items);
        eprintln!("extents:         {} ({} inline)", stats.extents, stats.inline_extents);
        eprintln!("data covered:    {} bytes", stats.data_bytes);
        eprintln!("checksums read:  {} bytes", stats.csum_bytes);
        eprintln!("stream:          {} bytes", stats.stream_bytes);
        eprintln!("tree ioctls:     {}", stats.tree_ioctls);
        eprintln!(
            "csum ioctls:     {} ({} hits, {} misses)",
            stats.csum_ioctls, stats.csum_hits, stats.csum_misses
        );
        eprintln!("csum time:       {:.3} s", stats.csum_time.as_secs_f64());
        eprintln!("hash time:       {:.3} s", stats.hash_time.as_secs_f64());
        eprintln!("time:            {:.3} s", elapsed.as_secs_f64());
    }

    let covered = stats.uncovered_bytes == 0;
    if !covered {
        eprintln!(
            "{}: {} bytes in {} inodes have no data checksum: {:?}",
            if cli.allow_uncovered { "warning" } else { "error" },
            stats.uncovered_bytes,
            stats.uncovered_inodes.len(),
            &stats.uncovered_inodes[..stats.uncovered_inodes.len().min(10)]
        );
    }

    println!("{}", hex::encode(hash));
    Ok(covered || cli.allow_uncovered)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
