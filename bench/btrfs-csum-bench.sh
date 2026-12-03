#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Write and read cost of the btrfs data checksums (crc32c, xxhash,
# sha256, blake2), on a loop device.
#
# Usage: btrfs-csum-bench.sh DIR|DEVICE
#
#   DIR     a loop device on a file in DIR: a tmpfs gives the CPU cost
#   DEVICE  an empty block device, used directly: this gives the real
#           cost of a disk.  ALL ITS DATA IS LOST
#
# See lib.sh for what is measured.
set -u
DIR=$1
# A block device is used directly; the other files go to a temporary
# directory
if [ -b "$DIR" ]; then WORK=$(mktemp -d); else WORK=$DIR; fi
F=$WORK/btrfs-bench.img
M=$WORK/btrfs-bench.mnt
N=512        # MiB written and read
RUNS=${RUNS:-3}   # runs for each setup (the average is printed)

# shellcheck source=bench/lib.sh
. "$(dirname "$0")/lib.sh"

cleanup() {
    umount "$M" 2>/dev/null
    [ -n "${OWN_LOOP:-}" ] && losetup -d "$DEV" 2>/dev/null
    [ "$WORK" = "$DIR" ] || rm -rf "$WORK"
    remove_random
    rm -rf "$F" "$M"
}
trap cleanup EXIT

if [ -b "$DIR" ]; then
    DEV=$DIR
else
    rm -f "$F"; touch "$F"; chattr +C "$F" 2>/dev/null; truncate -s 1G "$F"
    DEV=$(losetup --direct-io=on -f --show "$F")
    OWN_LOOP=1
fi
mkdir -p "$M"
make_random


if [ -b "$DIR" ]; then echo "backing: block device $DIR"; else echo "backing: $(findmnt -n -o FSTYPE --target "$DIR") ($DIR)"; fi
for csum in crc32c xxhash sha256 blake2; do
    # Remove old signatures (for example of dm-integrity): mkfs.btrfs
    # does not erase all of them
    wipefs -qa "$DEV"
    mkfs.btrfs -q -f -K --csum "$csum" "$DEV" >/dev/null || { echo "$csum: mkfs failed"; continue; }
    mount -t btrfs "$DEV" "$M" || { echo "$csum: mount failed"; continue; }
    run_rw "btrfs --csum $csum" "$M/data"
    umount "$M"
done
