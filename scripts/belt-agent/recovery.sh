#!/bin/sh /etc/rc.common
# Early recovery entry for the signed Belt installer. OpenWrt has mounted its
# persistent overlay before starting rc.d services. No network is needed here.
START=96

restore_pending() {
    local state stage key digest name
    state="$1"
    [ -s "$state" ] && [ ! -L "$state" ] || return 1
    IFS= read -r stage <"$state" || return 1
    case "$stage" in /root/*) ;; *) return 1 ;; esac
    [ "$(readlink -f "$stage")" = "$stage" ] || return 1
    key=/etc/owrt-remote/belt-agent-public-key.pem
    if [ "$stage" = /root/.belt-mobile/bundle ] && [ "$(cat /root/.belt-mobile/mode)" = fresh ]; then
        key="$stage/mobile.key"
        [ "$(openssl pkey -pubin -in "$key" -outform DER | sha256sum | cut -d' ' -f1)" = 07ae393c94175269659562909b80c4a942ea29e207c948f6e15eeb8458bec506 ] || return 1
    fi
    [ -f "$key" ] && [ ! -L "$key" ] || return 1
    for name in local.manifest local.manifest.sig install.sh; do
        [ -f "$stage/$name" ] && [ ! -L "$stage/$name" ] || return 1
    done
    openssl pkeyutl -verify -pubin -inkey "$key" -rawin \
        -in "$stage/local.manifest" -sigfile "$stage/local.manifest.sig" >/dev/null 2>&1 || return 1
    digest="$(sha256sum "$stage/install.sh" | awk '{print $1}')"
    grep -Fqx "$digest  install.sh" "$stage/local.manifest" || return 1
    unset OWRT_V126_TEST_ROOT
    /bin/sh "$stage/install.sh" recover "$stage" && [ ! -e "$state" ]
}

start() {
    local state
    state=/etc/owrt-remote/belt-pending-stage
    [ -e "$state" ] || [ -L "$state" ] || return 0
    if restore_pending "$state"; then
        logger -t owrt-remote 'Belt: проверка незавершённого обновления при загрузке завершена'
    else
        logger -t owrt-remote 'Belt: требуется локальное восстановление из резервной копии'
        return 1
    fi
}

# A separate session survives loss of SSH or termination of the detached
# updater group. Only the transaction that armed this helper owns this lock.
watch_installer() {
    local pid="$1" expected="$2" started="$3" marker lock
    marker=/etc/owrt-remote/belt-pending-stage
    lock=/tmp/owrt-remote-panel-update/lock
    while [ "$(cat "$marker" 2>/dev/null)" = "$expected" ] &&
        [ "$(awk '{print $22}' "/proc/$pid/stat" 2>/dev/null)" = "$started" ]; do
        sleep 2
    done
    [ "$(cat "$marker" 2>/dev/null)" = "$expected" ] || return 0
    if [ "$(cat "$lock/pid" 2>/dev/null)" = "$pid" ]; then
        rm -f "$lock/pid" "$lock/approve" "$lock/heartbeat.json" "$lock/belt-awaiting" "$lock/belt-trial" "$lock/belt-cancel" &&
            rmdir "$lock" || return 1
    fi
    start
}
