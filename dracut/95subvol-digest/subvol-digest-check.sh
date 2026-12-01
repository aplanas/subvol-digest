#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compute the digest of the root subvolume, extend it into the NvPCR
# "subvol", and compare it with subvol.digest= from the kernel command
# line.  Without subvol.digest= it only measures.
#
# On failure it shows a message and exits with an error, and the unit
# powers off the machine (FailureAction=poweroff).
#
# Kernel command line:
#   subvol.digest=<hex>             expected digest
#   subvol.digest.options=<a>,<b>   options for subvol-digest
#                                   (for example --allow-weak-csum)

# Seconds to show the message before the power off
WAIT=10

fail() {
    message="$1 The system will power off in $WAIT seconds."
    echo "$message"
    if command -v plymouth >/dev/null && plymouth --ping; then
        plymouth display-message --text="$message"
    fi
    sleep "$WAIT"
    exit 1
}

expected=
options=
for word in $(cat /proc/cmdline); do
    case "$word" in
        subvol.digest=*) expected="${word#subvol.digest=}" ;;
        subvol.digest.options=*) options="$(echo "${word#subvol.digest.options=}" | tr ',' ' ')" ;;
    esac
done

# Without an expected digest it only measures, and a failure (for
# example, a filesystem with crc32c checksums) must not stop the boot
# shellcheck disable=SC2086
if ! digest="$(subvol-digest $options /sysroot)"; then
    if [ -z "$expected" ]; then
        echo "Cannot compute the digest of the root subvolume, nothing measured"
        exit 0
    fi
    fail "Cannot compute the digest of the root subvolume."
fi
echo "Root subvolume digest: $digest"

if ! /usr/lib/systemd/systemd-pcrextend --graceful --nvpcr=subvol "subvol-digest:$digest"; then
    echo "Cannot extend the NvPCR subvol"
fi

if [ -n "$expected" ] && [ "$expected" != "$digest" ]; then
    fail "The root subvolume was modified: its digest is not $expected."
fi
exit 0
