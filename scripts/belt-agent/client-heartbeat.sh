# Produce the same installation binding for the heartbeat writer and CGI reader.
client_heartbeat_binding() {
    printf '%s\n' "$1" "$2" "$3" | sha256sum | awk '{print $1}'
}

client_heartbeat_uptime() {
    awk 'NR==1 && $1 ~ /^[0-9]+[.][0-9]+$/ {print int($1); exit}' /proc/uptime
}

client_heartbeat_record() {
    local response directory endpoint hub request binding received confirmed checked age luci ssh
    response="$1"; directory="$2"; endpoint="$3"; hub="$4"; request="$5"
    [ "$(jsonfilter -i "$response" -e '@.ok' 2>/dev/null)" = true ] || return 0
    [ "$(jsonfilter -i "$response" -e '@.heartbeat_ignored' 2>/dev/null)" != true ] || return 0
    binding="$(client_heartbeat_binding "$hub" "$(jsonfilter -i "$request" -e '@.id' 2>/dev/null)" \
        "$(jsonfilter -i "$request" -e '@.agent_identity' 2>/dev/null)")"
    received="$(client_heartbeat_uptime)"
    confirmed="$(date +%s)"
    checked=0; age=0; luci=unknown; ssh=unknown
    case "$endpoint" in
        https://*)
            checked="$(jsonfilter -i "$response" -e '@.reverse_observations.checked_at' 2>/dev/null)"
            age="$(jsonfilter -i "$response" -e '@.reverse_observations.age' 2>/dev/null)"
            luci="$(jsonfilter -i "$response" -e '@.reverse_observations.luci' 2>/dev/null)"
            ssh="$(jsonfilter -i "$response" -e '@.reverse_observations.ssh' 2>/dev/null)"
            case "$checked" in ''|0*|*[!0-9]*) checked=0 ;; esac
            case "$age" in ''|0[0-9]*|*[!0-9]*) checked=0 ;; esac
            case "$luci:$ssh" in available:available|available:failed|failed:available|failed:failed) ;; *) checked=0 ;; esac
            if [ "$checked" = 0 ] || [ "${#checked}" -gt 10 ] || [ "${#age}" -gt 7 ]; then
                checked=0; age=0; luci=unknown; ssh=unknown
            fi ;;
    esac
    [ -n "$received" ] && [ -n "$binding" ] || return 0
    # The response directory is already private. Publish only validated scalars, atomically.
    (umask 077; printf '%s %s %s %s %s %s %s\n' "$binding" "$received" "$confirmed" "$checked" "$age" "$luci" "$ssh" >"$directory/overview") &&
        mv -f "$directory/overview" /tmp/owrt-remote-heartbeat-overview
}
