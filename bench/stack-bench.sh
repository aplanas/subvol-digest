#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Write and read cost of complete storage stacks: btrfs (with a data
# checksum) on top of nothing, LUKS2, or LUKS2 with dm-integrity.  All
# the stacks write and read a file, so they can be compared with each
# other.
#
# Usage: stack-bench.sh DIR|DEVICE
#
#   DIR     a loop device on a file in DIR: a tmpfs gives the CPU cost
#   DEVICE  an empty block device, used directly: this gives the real
#           cost of a disk.  ALL ITS DATA IS LOST
#
# See lib.sh for what is measured.  The AEAD device is built with dmsetup:
# cryptsetup checks the cipher with AF_ALG, and AF_ALG cannot bind an
# AEAD on Linux 7.3.6.
set -u
DIR=$1
# A block device is used directly; the other files go to a temporary
# directory
if [ -b "$DIR" ]; then WORK=$(mktemp -d); else WORK=$DIR; fi
F=$WORK/stack-bench.img
KEY=$WORK/stack-bench.key
M=$WORK/stack-bench.mnt
N=512        # MiB written and read
RUNS=${RUNS:-3}   # runs for each setup (the average is printed)

# shellcheck source=bench/lib.sh
. "$(dirname "$0")/lib.sh"

cleanup() {
    umount "$M" 2>/dev/null
    remove_devices
    [ -n "${OWN_LOOP:-}" ] && losetup -d "$DEV" 2>/dev/null
    [ "$WORK" = "$DIR" ] || rm -rf "$WORK"
    rm -rf "$F" "$KEY" "$M"
    remove_random
}
trap cleanup EXIT

# Remove the device-mapper devices of a test.  cryptsetup first: it also
# removes the integrity sub-device of LUKS2 (bench_dif).  Then the AEAD
# devices made with dmsetup
remove_devices() {
    cryptsetup close bench 2>/dev/null
    dmsetup remove bench 2>/dev/null
    dmsetup remove bench-int 2>/dev/null
    dmsetup remove bench_dif 2>/dev/null
    udevadm settle
}

if [ -b "$DIR" ]; then
    DEV=$DIR
else
    rm -f "$F"; touch "$F"; chattr +C "$F" 2>/dev/null; truncate -s 1200M "$F"
    DEV=$(losetup --direct-io=on -f --show "$F")
    OWN_LOOP=1
fi
head -c 64 /dev/urandom > "$KEY"
mkdir -p "$M"
make_random


# Fill a device with zeros, so that every sector has a valid tag
fill() {
    dd if=/dev/zero of="$1" bs=1M oflag=direct status=none 2>/dev/null
    return 0
}

# Lower devices.  Each one prints the device to use, or fails
lower_none() { echo "$DEV"; }

lower_luks() {  # luksFormat options
    cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
        --key-file "$KEY" "$@" "$DEV" >/dev/null 2>&1 || return 1
    cryptsetup open --key-file "$KEY" "$DEV" bench || return 1
    echo /dev/mapper/bench
}

lower_aead() {  # dm-integrity mode: J (journal) or D (no journal)
    local p
    dd if=/dev/zero of="$DEV" bs=1M count=8 oflag=direct status=none
    dmsetup create bench-int --table "0 8 integrity $DEV 0 28 $1 0" || return 1
    p=$(dmsetup status bench-int | awk '{print $5}')
    dmsetup suspend bench-int
    dmsetup reload bench-int --table "0 $p integrity $DEV 0 28 $1 0"
    dmsetup resume bench-int
    dmsetup create bench --table "0 $p crypt capi:gcm(aes)-random \
$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n') 0 /dev/mapper/bench-int 0 1 integrity:28:aead" || return 1
    fill /dev/mapper/bench
    echo /dev/mapper/bench
}

close_lower() {
    remove_devices
    wipefs -qa "$DEV"
}

stack() {  # name, csum, lower function, its arguments
    local name=$1 csum=$2 dev
    shift 2
    if ! dev=$("$@"); then
        echo "$name: cannot create the lower device"; close_lower; return
    fi
    wipefs -qa "$dev"
    mkfs.btrfs -q -f -K --csum "$csum" "$dev" >/dev/null || { echo "$name: mkfs failed"; close_lower; return; }
    mount -t btrfs "$dev" "$M" || { echo "$name: mount failed"; close_lower; return; }
    run_rw "$name" "$M/data"
    umount "$M"
    close_lower
}

XTS="--cipher aes-xts-plain64 --key-size 512"

if [ -b "$DIR" ]; then echo "backing: block device $DIR"; else echo "backing: $(findmnt -n -o FSTYPE --target "$DIR") ($DIR)"; fi
# shellcheck disable=SC2086
{
stack "btrfs crc32c" crc32c lower_none
stack "btrfs crc32c / LUKS2" crc32c lower_luks $XTS
stack "btrfs sha256 / LUKS2" sha256 lower_luks $XTS
stack "btrfs blake2 / LUKS2" blake2 lower_luks $XTS
stack "btrfs crc32c / LUKS2 + hmac-sha256" crc32c lower_luks $XTS --integrity hmac-sha256
stack "btrfs crc32c / LUKS2 + hmac-sha256, no journal" crc32c lower_luks $XTS --integrity hmac-sha256 --integrity-no-journal
stack "btrfs crc32c / LUKS2 + aead" crc32c lower_aead J
stack "btrfs crc32c / LUKS2 + aead, no journal" crc32c lower_aead D
stack "btrfs sha256 / LUKS2 + aead, no journal" sha256 lower_aead D
}
