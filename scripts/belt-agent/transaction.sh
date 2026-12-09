# Shared by the signed agent and the installer before touching router state.
belt_legacy_transaction_active() {
    local state
    for state in /etc/owrt-remote/bootstrap/ready.json /etc/owrt-remote/bootstrap/clearing.json; do
        [ ! -e "$state" ] && [ ! -L "$state" ] || return 0
    done
    state=/etc/owrt-remote/migration/state.json
    [ ! -L "$state" ] || return 0
    [ -e "$state" ] || return 1
    [ -f "$state" ] && [ "$(jsonfilter -i "$state" -e '@.phase' 2>/dev/null)" = retired ] && return 1
    return 0
}

belt_transaction_active() {
    [ -d /tmp/owrt-remote-panel-update/lock ] ||
        [ -e /etc/owrt-remote/belt-pending-stage ] || belt_legacy_transaction_active
}
