#!/bin/sh
set -eu
set +x
umask 077
root=/root/.belt-mobile
stage=$root/bundle
cd "$stage"
hub="$(cat "$root/hub")"
mode="$(cat "$root/mode")"
result() { printf '%s\n' "$1" >"$root/result.new" && mv "$root/result.new" "$root/result"; }
# The HUB has already accepted the installation. Failure to refresh metadata
# must never start a rollback or expose the catalog response in the log.
catalog_summary() {
    local state
    if state="$(sh /usr/lib/owrt-remote/panel-update.sh check 2>/dev/null | jsonfilter -e '@.status' 2>/dev/null)"; then
        case "$state" in
            current) echo 'Каталог проверен, сборка актуальна.'; return 0 ;;
            available) echo 'Каталог проверен, доступно обновление.'; return 0 ;;
        esac
    fi
    echo 'WARN [RO_CATALOG] Проверку каталога можно повторить через ro update.'
}
post() {
    curl -q --proto '=https' --fail --silent --show-error --connect-timeout 4 --max-time 16 --max-filesize 32768 \
        -H 'Content-Type: application/json' --data-binary @"$2" -o "$root/reply" "$hub/api/belt-mobile/$1"
}
report() {
    sed "s/}$/,\"step\":\"$2\"}/" "$root/request" >"$root/progress"
    post "$1" "$root/progress" >/dev/null 2>&1 || true
}
failed() {
    rc=$?
    [ "$rc" = 0 ] || {
        # A committed installation can lose the final HTTPS response. Keep
        # its scoped session for finish. A pending rollback keeps its lock.
        if [ "$step" != 'приёмка после установки' ] && [ ! -e /etc/owrt-remote/belt-pending-stage ]; then
            report abort "$stage_code"
        elif [ -e /etc/owrt-remote/belt-pending-stage ]; then
            report progress rollback_pending
        else
            report progress verify
        fi
        result "HOLD. Этап: $step. Проверьте /root/.belt-mobile/worker.log и состояние локального восстановления."
    }
    exit "$rc"
}
install_trial() {
    step=preflight; stage_code=preflight
    report progress "$stage_code"
    if [ "$mode" = fresh ]; then
        step='подготовка чистого OpenWrt'; stage_code=packages
        report progress "$stage_code"
        sh files/usr/sbin/owrt-remote belt-fresh-stage "$stage"
    fi
    sh install.sh check "$stage" >"$root/check"
    profile="$(sed -n 's/^BELT_PROFILE=\([a-f0-9]\{64\}\) .*/\1/p' "$root/check")"
    [ "${#profile}" = 64 ]
    sed "s/}$/,\"profile\":\"$profile\"}/" "$root/request" >"$root/begin"
    step='подтверждение исходного состояния'; stage_code=baseline
    report progress "$stage_code"
    i=0
    until post begin "$root/begin"; do
        i=$((i + 1)); [ "$i" -lt 20 ] || exit 1
        sleep 3
        if [ "$mode" = migration ]; then
            # A fast first response can share the claim's second. Require a
            # later individual heartbeat while both reverse links settle.
            /usr/sbin/owrt-remote heartbeat >/dev/null 2>&1 || true
        fi
    done
    BELT_EXPECTED_BASELINE="$(sed -n 's/^BELT_BASELINE=\([a-f0-9]\{64\}\)$/\1/p' "$root/check")"
    [ "${#BELT_EXPECTED_BASELINE}" = 64 ] && export BELT_EXPECTED_BASELINE || exit 1
    step='пробная установка'; stage_code=install
    report progress "$stage_code"
    result 'Идёт пробная установка. Ожидание heartbeat, LuCI и SSH.'
    if grep -Fqx V126_ROUTER_ALREADY_INSTALLED "$root/check"; then
        # The same immutable build can be admitted again after a Fleet install.
        sh /usr/sbin/owrt-remote belt-boot-check || return 1
        i=0
        while [ "$i" -lt 30 ]; do
            /usr/sbin/owrt-remote heartbeat >/dev/null 2>&1 || true
            if post probe "$root/request" && [ "$(jsonfilter -i "$root/reply" -e '@.phase')" = approved ]; then
                sh /usr/lib/owrt-remote/logs.sh event 'Router Orchestrator: повторная проверка установленной сборки' ok </dev/null
                return
            fi
            sleep 3; i=$((i + 1))
        done
        return 1
    fi
    sh install.sh install "$stage"
}
step=preflight; stage_code=preflight
trap failed EXIT
if [ "${1:-}" != finish ]; then install_trial; fi
step='приёмка после установки'; stage_code=verify
report progress verify
i=0
while [ "$i" -lt 15 ]; do
    /usr/sbin/owrt-remote heartbeat >/dev/null 2>&1 || true
    /usr/sbin/owrt-remote logs-sync >/dev/null 2>&1 || true
    if post finish "$root/request" && [ "$(jsonfilter -i "$root/reply" -e '@.phase')" = complete ]; then
        summary="$(catalog_summary)"
        printf '%s\n' "$summary"
        result "PASS. HUB подтвердил работающую сборку после установки, индивидуальный heartbeat, LuCI и SSH. $summary"
        : >"$root/complete"
        rm -f "$root/offer" "$root/session" "$root/begin" "$root/request" "$root/reply" "$root/progress"
        exit 0
    fi
    sleep 4; i=$((i + 1))
done
exit 1
