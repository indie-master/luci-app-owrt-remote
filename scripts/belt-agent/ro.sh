#!/bin/sh
set -eu
set +x
umask 077
# RO_SESSION
agent=/usr/sbin/owrt-remote
service=/etc/init.d/owrt-remote
help() {
    cat <<'EOF'
Router Orchestrator
  ro status                     Состояние агента и локальной транзакции
  ro doctor                     Диагностика без изменения настроек
  ro logs                       Журнал агента
  ro connect HTTPS SHA256 [ID]   Подключение с приглашением Owner
  ro update [HTTPS SHA256 ID]    Проверка каталога или обновление с приглашением
  ro start | stop | restart     Управление службой
  ro help
EOF
}
fail() { printf 'FAIL [%s] %s\n' "$1" "$2" >&2; exit 1; }

snapshot() {
    if [ -e /etc/owrt-remote/belt-pending-stage ]; then
        printf 'WARN [RO_TRANSACTION] Требуется штатное восстановление. Журнал: /root/.belt-mobile/worker.log\n'
    elif [ -d /tmp/owrt-remote-panel-update/lock ]; then
        printf 'INFO [RO_TRANSACTION] Выполняется обновление\n'
    fi
    if [ -s /usr/share/owrt-remote/belt-agent-build ]; then
        printf 'INFO [RO_BUILD] '; cat /usr/share/owrt-remote/belt-agent-build
    fi
    if ! uci -q get owrtremote.main.hub_url >/dev/null || [ -z "$(uci -q get owrtremote.main.hub_url)" ]; then
        printf 'INFO [RO_HUB] Агент не настроен\n'
    fi
    if "$service" running >/dev/null 2>&1; then printf 'OK [RO_AGENT] Служба работает\n'
    else printf 'WARN [RO_AGENT] Служба остановлена\n'; fi
    printf 'INFO [RO_XRAY] %s\n' "$("$agent" xray-status 2>/dev/null || true)"
    "$agent" xray-version 2>/dev/null || true
}

connect() (
    local hub hash ticket got
    [ "$#" -ge 2 ] && [ "$#" -le 3 ] || fail RO_INVITE 'Введите HTTPS, SHA256 bootstrap и ID приглашения из HUB'
    hub=$1; hash=$2; ticket=${3:-}
    case "$hub" in https://*) ;; *) fail RO_HUB 'Требуется HTTPS HUB' ;; esac
    case "${hub#https://}" in ''|*[!A-Za-z0-9.:-]*) fail RO_HUB 'Неверный HTTPS origin' ;; esac
    case "$hash" in *[!0-9a-f]*) fail RO_TRUST 'Неверная SHA256 bootstrap' ;; esac
    case "$ticket" in *[!0-9a-f]*) fail RO_INVITE 'Неверный ID приглашения' ;; esac
    [ "${#hash}" = 64 ] && { [ -z "$ticket" ] || [ "${#ticket}" = 16 ]; } ||
        fail RO_TRUST 'Нужны SHA256 и ID из команды, созданной в HUB'
    command -v usign >/dev/null || fail RO_PACKAGES 'Для проверки bootstrap требуется штатный usign'
    temp="$(mktemp -d /tmp/ro-connect.XXXXXX)"
    trap 'rm -rf "$temp"' EXIT
    cd "$temp"
    curl -q --proto '=https' --fail --silent --show-error --connect-timeout 5 --max-time 15 --max-filesize 131072 \
        -o a "$hub/api/belt-mobile/bootstrap" || fail RO_FETCH 'Не удалось получить bootstrap HUB'
    got="$(sha256sum a | cut -d' ' -f1)"
    [ "$got" = "$hash" ] && tar -xf a && usign -V -p k -m m || fail RO_TRUST 'Bootstrap отличается от приглашения Owner'
    unset OWRT_V126_TEST_ROOT OWRT_REMOTE_CONFIG_DIR OWRT_REMOTE_CONFIG_DELTA
    sh m "$hub" auto "$ticket" || exit "$?"
    result=/root/.belt-mobile/result
    log=/root/.belt-mobile/worker.log
    printf '%s\n' 'INFO [RO_INSTALL] Журнал фоновой операции: /root/.belt-mobile/worker.log'
    previous=''
    for second in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if [ -f "$result" ]; then
            line="$(tail -n 1 "$result")"
            case "$line" in PASS*) printf '%s\n' "$line"; exit 0 ;; FAIL*|HOLD*) printf '%s\n' "$line" >&2; exit 1 ;; esac
        fi
        if [ -f "$log" ]; then
            line="$(sed -n 's/^INFO \[RO_INSTALL\] \([a-z_]*\)$/\1/p' "$log" | tail -n 1)"
            if [ -n "$line" ] && [ "$line" != "$previous" ]; then
                printf 'INFO [RO_INSTALL] %s\n' "$line"
                previous="$line"
            fi
        fi
        sleep 1
    done
    printf '%s\n' 'INFO [RO_INSTALL] Операция продолжается независимо от SSH'
)

command=${1:-help}
[ "$#" = 0 ] || shift
case "$command" in
    help|-h|--help) help ;;
    status) snapshot ;;
    doctor)
        snapshot
        uname -m
        sed -n '/^DISTRIB_RELEASE=/p; /^DISTRIB_ARCH=/p' /etc/openwrt_release 2>/dev/null || true
        df -Pk /root /tmp
        awk '/^MemAvailable:/{print}' /proc/meminfo
        for tool in uci ubus jsonfilter openssl curl sha256sum flock usign; do
            command -v "$tool" >/dev/null || printf 'WARN [RO_PACKAGES] Нет %s\n' "$tool"
        done
        if ro_session_select; then
            printf 'OK [RO_SESSION] %s\n' "$ro_backend"
        else
            printf 'WARN [RO_SESSION] Недоступен фоновый запуск\n'
        fi
        date -u
        hub="$(uci -q get owrtremote.main.hub_url || true)"
        case "$hub" in
            https://*)
                if curl -q --proto '=https' --silent --fail --connect-timeout 4 --max-time 8 \
                    --max-filesize 32768 -o /dev/null "${hub%/}/health"; then
                    printf 'OK [RO_TLS] DNS, TLS и HTTP HUB доступны\n'
                else printf 'WARN [RO_TLS] Не подтверждён доступ к HTTPS HUB. Проверьте DNS, время и сертификат\n'; fi ;;
            *) printf 'WARN [RO_HUB] HTTPS HUB не настроен\n' ;;
        esac
        if [ -s /tmp/owrt-remote-heartbeat-last ]; then
            sed -n 's/^.*; reason=\([a-z_]*\); .*$/INFO [RO_HEARTBEAT] \1/p' /tmp/owrt-remote-heartbeat-last
        fi
        if [ -f /etc/owrt-remote/belt-agent-public-key.pem ]; then
            sh /usr/lib/owrt-remote/panel-update.sh cached || true
        else printf 'INFO [RO_TRUST] Ключ установки HUB отсутствует\n'; fi
        ;;
    logs) exec sh /usr/lib/owrt-remote/logs.sh read ;;
    connect) connect "$@" ;;
    update)
        if [ "$#" -gt 0 ]; then
            [ -s /etc/config/owrtremote ] || fail RO_HUB 'Сначала подключите агент командой ro connect'
            connect "$@"
        else
            result="$(sh /usr/lib/owrt-remote/panel-update.sh check)" || fail RO_CATALOG 'Не удалось проверить каталог'
            printf '%s\n' "$result"
            case "$(printf '%s\n' "$result" | jsonfilter -e '@.status')" in
                available|current|local_newer) ;;
                *) fail RO_CATALOG 'Доверенный совместимый каталог недоступен' ;;
            esac
        fi ;;
    start|stop|restart)
        [ "$#" = 0 ] || fail RO_USAGE 'Лишние параметры'
        [ ! -e /etc/owrt-remote/belt-pending-stage ] && [ ! -d /tmp/owrt-remote-panel-update/lock ] ||
            fail RO_TRANSACTION 'Подождите завершения транзакции или штатного восстановления'
        if [ "$command" != start ]; then printf 'WARN [RO_ACCESS] Действие может оборвать удалённый доступ\n' >&2; fi
        exec "$service" "$command" ;;
    *) help >&2; exit 2 ;;
esac
