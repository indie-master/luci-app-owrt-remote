client_reverse_overview() {
    local binding received confirmed checked age luci ssh extra now interval elapsed freshness identity
    heartbeat_stamp=''; reverse_stamp=''; reverse_luci=unknown; reverse_ssh=unknown
    if ! read -r binding received confirmed checked age luci ssh extra 2>/dev/null </tmp/owrt-remote-heartbeat-overview; then
        [ "$hub_state" != acknowledged ] || hub_state=unknown
        return
    fi
    identity="$(printf '%s' "$(uci_get vless_uuid '')" | sha256sum | awk '{print $1}')"
    [ -z "$extra" ] && [ "$hub_state" != unconfigured ] &&
        [ "$binding" = "$(client_heartbeat_binding "$(uci_get hub_url '')" "$(uci_get router_id main)" "$identity")" ] || {
        [ "$hub_state" != acknowledged ] || hub_state=unknown
        return
    }
    # Age advances with kernel uptime. Wall-clock correction cannot refresh a stale observation.
    now="$(client_heartbeat_uptime)"
    interval="$(uci_get heartbeat_interval 30)"
    elapsed="$(awk -v now="$now" -v received="$received" 'BEGIN {
        if (now ~ /^[0-9]+$/ && received ~ /^[0-9]+$/ && now >= received) print int(now - received)
    }')"
    if [ -z "$elapsed" ]; then
        [ "$hub_state" != acknowledged ] || hub_state=unknown
        return
    fi
    case "$confirmed" in ''|*[!0-9]*) ;; *) heartbeat_stamp="$(date -u -d "@$confirmed" '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null)" ;; esac
    freshness="$(awk -v interval="$interval" 'BEGIN {
        if (interval !~ /^[0-9]+$/) interval=30
        interval = interval < 10 ? 10 : (interval > 3600 ? 3600 : interval)
        print interval * 3 + 30
    }')"
    if [ "$hub_state" = acknowledged ] && [ "$elapsed" -ge "$freshness" ]; then hub_state=stale; fi
    case "$checked" in ''|0*|*[!0-9]*) return ;; esac
    case "$age" in ''|0[0-9]*|*[!0-9]*) return ;; esac
    [ "${#checked}" -le 10 ] && [ "${#age}" -le 7 ] || return
    case "$luci:$ssh" in available:available|available:failed|failed:available|failed:failed) ;; *) return ;; esac
    reverse_stamp="$(date -u -d "@$checked" '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null)"
    if [ "$hub_state" = acknowledged ] && [ -n "$reverse_stamp" ] && [ "$((elapsed + age))" -lt "$freshness" ]; then
        reverse_luci="$luci"
        reverse_ssh="$ssh"
    fi
}

client_reverse_metric() {
    local value tone
    case "$2" in
        available) value='Доступен'; tone=good ;;
        failed) value='Ошибка проверки'; tone=bad ;;
        *) value='Неизвестно или данные устарели'; tone=unknown ;;
    esac
    metric "$1" "$value · ${reverse_stamp:-Проверок пока нет}" "$tone"
}
