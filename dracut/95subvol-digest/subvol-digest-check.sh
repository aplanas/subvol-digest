#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compute the digest of the root subvolume, extend it into the NvPCR
# "subvol", and compare it with subvol.digest= from the kernel command
# line.  Without subvol.digest= it only measures.  It also measures the
# /etc of the snapshot.
#
# On failure it shows a message and exits with an error, and the unit
# powers off the machine (FailureAction=poweroff).
#
# Kernel command line:
#   subvol.digest=<hex>             expected digest
#   subvol.digest.etc=<hex>         digest of the /etc of the transaction
#                                   (only logged)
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
expected_etc=
options=
for word in $(cat /proc/cmdline); do
    case "$word" in
        subvol.digest=*) expected="${word#subvol.digest=}" ;;
        subvol.digest.etc=*) expected_etc="${word#subvol.digest.etc=}" ;;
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

# Measure the /etc of the snapshot too (only measure: /etc is writable).
# On the first boot it runs before the /etc of the parent is merged, so
# it records the /etc of the transaction.  On the next boots it records
# the /etc as it was at the last shutdown.  The last record of a snapshot
# is the state of its /etc when it stopped being the booted one.
# shellcheck disable=SC2086
# The digest leaves out kernel/cmdline.d, where the snapper plugin
# writes subvol.digest.etc (the /etc of the transaction).  Only a
# record: /etc changes after the first boot
if etc_digest="$(subvol-digest $options --exclude kernel/cmdline.d /sysroot/etc 2>/dev/null)"; then
    if [ -n "$expected_etc" ]; then
        echo "/etc digest: $etc_digest (the /etc of the transaction, valid until the first boot: $expected_etc)"
    else
        echo "/etc digest: $etc_digest"
    fi
    if ! /usr/lib/systemd/systemd-pcrextend --graceful --nvpcr=subvol "subvol-digest-etc:$etc_digest"; then
        echo "Cannot extend the NvPCR subvol"
    fi
fi

if [ -n "$expected" ] && [ "$expected" != "$digest" ]; then
    fail "The root subvolume was modified: its digest is not $expected."
fi
exit 0
