#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Write and read cost of dm-crypt and dm-integrity, on a loop device.
#
# Usage: integrity-bench.sh DIR|DEVICE
#
#   DIR     a loop device on a file in DIR: a tmpfs gives the CPU cost
#   DEVICE  an empty block device, used directly: this gives the real
#           cost of a disk.  ALL ITS DATA IS LOST
#
# See lib.sh for what is measured.  The AEAD stack is built
# with dmsetup: cryptsetup checks the cipher with AF_ALG, and AF_ALG
# cannot bind an AEAD on this kernel.
set -u
DIR=$1
# A block device is used directly; the other files go to a temporary
# directory
if [ -b "$DIR" ]; then WORK=$(mktemp -d); else WORK=$DIR; fi
F=$WORK/integrity-bench.img
KEY=$WORK/integrity-bench.key
N=256        # MiB written and read
RUNS=${RUNS:-3}   # runs for each setup (the average is printed)

# shellcheck source=bench/lib.sh
. "$(dirname "$0")/lib.sh"

cleanup() {
    remove_devices
    [ -n "${OWN_LOOP:-}" ] && losetup -d "$DEV" 2>/dev/null
    [ "$WORK" = "$DIR" ] || rm -rf "$WORK"
    remove_random
    rm -f "$F" "$KEY"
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
    rm -f "$F"; touch "$F"; chattr +C "$F" 2>/dev/null; truncate -s 512M "$F"
    DEV=$(losetup --direct-io=on -f --show "$F")
    OWN_LOOP=1
fi
head -c 64 /dev/urandom > "$KEY"
make_random


bench() {  # name device
    run_rw "$1" "$2"
}

luks() {  # name, then luksFormat options
    local name="$1"; shift
    cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
        --key-file "$KEY" "$@" "$DEV" >/dev/null 2>&1 || { echo "$name: format failed"; return; }
    cryptsetup open --key-file "$KEY" "$DEV" bench || { echo "$name: open failed"; return; }
    bench "$name" /dev/mapper/bench
    cryptsetup close bench
    wipefs -qa "$DEV"
}

aead() {  # name, dm-integrity mode (J journal, D direct)
    local p
    dd if=/dev/zero of="$DEV" bs=1M count=8 oflag=direct status=none
    dmsetup create bench-int --table "0 8 integrity $DEV 0 28 $2 0"
    p=$(dmsetup status bench-int | awk '{print $5}')
    dmsetup suspend bench-int
    dmsetup reload bench-int --table "0 $p integrity $DEV 0 28 $2 0"
    dmsetup resume bench-int
    dmsetup create bench --table "0 $p crypt capi:gcm(aes)-random \
$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n') 0 /dev/mapper/bench-int 0 1 integrity:28:aead"
    bench "$1" /dev/mapper/bench
    dmsetup remove bench; dmsetup remove bench-int
    wipefs -qa "$DEV"
}

if [ -b "$DIR" ]; then echo "backing: block device $DIR"; else echo "backing: $(findmnt -n -o FSTYPE --target "$DIR") ($DIR)"; fi
bench "no encryption" "$DEV"
luks "LUKS2 aes-xts (no integrity)" --cipher aes-xts-plain64 --key-size 512
luks "LUKS2 aes-xts + hmac-sha256" --cipher aes-xts-plain64 --key-size 512 --integrity hmac-sha256 --integrity-no-wipe
luks "  same, no journal" --cipher aes-xts-plain64 --key-size 512 --integrity hmac-sha256 --integrity-no-wipe --integrity-no-journal
aead "aes-gcm-random (aead)" J
aead "  same, no journal" D
