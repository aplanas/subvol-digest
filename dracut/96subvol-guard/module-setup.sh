#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# called by dracut
check() {
    require_binaries subvol-guard || return 1
    # Only when requested with --add subvol-guard
    return 255
}

# called by dracut
depends() {
    echo systemd
}

# called by dracut
install() {
    inst_binary subvol-guard
    inst_simple "$moddir/subvol-guard.sh" /usr/lib/subvol-guard/start
    inst_simple "$moddir/subvol-guard.service" "$systemdsystemunitdir/subvol-guard.service"
    $SYSTEMCTL -q --root "$initdir" add-wants initrd.target subvol-guard.service
}
