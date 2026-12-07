#!/bin/sh
# Copy this launcher from the reviewed fork checkout using trusted local SSH.
set -eu
umask 077
[ "$(id -u)" = 0 ] || exit 1
[ "$#" = 2 ] || { echo 'Usage: sh belt-run.sh install|approve|status|rollback /root/bundle'; exit 2; }
action=$1
case "$2" in /root/*) ;; *) echo 'Stage must be under /root'; exit 2 ;; esac
stage=$(readlink -f "$2")
case "$stage" in /root/*) ;; *) exit 2 ;; esac
key=/etc/owrt-remote/belt-agent-public-key.pem
[ -f "$key" ] && [ ! -L "$key" ] || { echo 'Enroll the verified fork public key first'; exit 1; }
cd "$stage"
openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in local.manifest -sigfile local.manifest.sig >/dev/null
grep -Fqx "$(sha256sum install.sh | awk '{print $1}')  install.sh" local.manifest
unset OWRT_V126_TEST_ROOT
case "$action" in
    install)
        log=$(mktemp /tmp/belt-v126-pilot.XXXXXX)
        nohup sh ./install.sh install "$stage" >"$log" 2>&1 </dev/null &
        printf 'Pilot started. Log %s\n' "$log" ;;
    approve)
        lock=/tmp/owrt-remote-panel-update/lock
        [ -f "$lock/belt-awaiting" ] && [ "$(cat "$lock/belt-trial")" = "$stage" ] ||
            { echo 'This Router Orchestrator pilot is not awaiting acceptance'; exit 1; }
        touch "$lock/approve" ;;
    status|rollback) exec sh ./install.sh "$action" "$stage" ;;
    *) exit 2 ;;
esac
