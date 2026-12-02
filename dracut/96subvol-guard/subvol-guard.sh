#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Start subvol-guard in the initrd, and pin its links.
#
# Kernel command line:
#   subvol-guard.devices=1   protect the block devices under the root
#                            file system too.  This refuses LUKS header
#                            changes (enroll), resize and encryption
#                            tools.  The command line is measured, so
#                            removing it for one boot is noticed by the
#                            TPM.

options=
for word in $(cat /proc/cmdline); do
    case "$word" in
        subvol-guard.devices=1|subvol-guard.devices=yes) options="--root-devices" ;;
        subvol-guard.devices=0|subvol-guard.devices=no) options= ;;
    esac
done

# shellcheck disable=SC2086
exec /usr/bin/subvol-guard --sysroot /sysroot --root --etc $options --pin /sys/fs/bpf/subvol-guard
