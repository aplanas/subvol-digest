#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# called by dracut
check() {
    require_binaries subvol-digest || return 1
    # Only when requested with --add subvol-digest
    return 255
}

# called by dracut
depends() {
    echo systemd systemd-pcrextend
}

# called by dracut
install() {
    inst_binary subvol-digest
    inst_simple "$moddir/subvol-digest-check.sh" /usr/lib/subvol-digest/check
    inst_simple "$moddir/subvol-digest-check.service" \
        "$systemdsystemunitdir/subvol-digest-check.service"
    $SYSTEMCTL -q --root "$initdir" add-wants initrd.target subvol-digest-check.service
}
