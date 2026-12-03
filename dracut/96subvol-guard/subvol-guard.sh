#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Start subvol-guard in the initrd.  It attaches its programs to the root
# cgroup, where they stay until the next boot.
#
# Kernel command line:
#   subvol-guard=snapshots   protect the booted snapshot, the older
#                            snapshots and their /etc
#   subvol-guard=devices     the same, and the block devices under the
#                            root file system.  This refuses LUKS header
#                            changes (enroll), resize and encryption
#                            tools
#   subvol-guard=off         do not start the guard (also without the
#                            option)
#
# The packages subvol-guard-snapshots and subvol-guard-devices add the
# option with a drop-in in /usr/lib/kernel/cmdline.d.  The command line
# is measured, so changing it for one boot is noticed by the TPM.

level=off
for word in $(cat /proc/cmdline); do
    case "$word" in
        subvol-guard=*) level="${word#subvol-guard=}" ;;
    esac
done

case "$level" in
    snapshots) options= ;;
    devices) options="--root-devices" ;;
    off)
        echo "subvol-guard is off"
        exit 0
        ;;
    *)
        echo "subvol-guard: unknown level '$level', the guard is off"
        exit 0
        ;;
esac

# shellcheck disable=SC2086
exec /usr/bin/subvol-guard --sysroot /sysroot --root --etc $options --persist
