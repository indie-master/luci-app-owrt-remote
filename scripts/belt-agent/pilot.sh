pilot_uci() { uci -q get "owrtremote.main.$1"; }
pilot_xray_value() {
    jsonfilter -i "$1" -e "@.outbounds[@.tag=\"$2\"].$3" 2>/dev/null
}

pilot_preflight() {
    local tool host port uuid tag endpoint version arch manager missing first_uuid tls opt
    [ "$(id -u)" = 0 ] || die 'root required'
    missing=''
    for tool in uci ubus jsonfilter openssl curl sha256sum readlink tar; do
        command -v "$tool" >/dev/null || missing="$missing $tool"
    done
    manager=unknown
    if command -v apk >/dev/null; then manager=apk
    elif command -v opkg >/dev/null; then manager=opkg; fi
    [ -z "$missing" ] || die "missing commands ($manager):$missing"
    [ "$manager" != unknown ] || die 'OpenWrt package manager not found'
    version="$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" /etc/openwrt_release)"
    arch="$(sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" /etc/openwrt_release)"
    case "$version" in
        23.05.*|24.10.*) ;;
        *) die 'OpenWrt release outside the reviewed 23.05 and 24.10 families' ;;
    esac
    case "$arch" in ''|*[!A-Za-z0-9._-]*) die 'OpenWrt architecture not reported' ;; esac
    awk '/^MemAvailable:/ && $2 >= 16384 {ok=1} END {exit !ok}' /proc/meminfo || die 'less than 16 MiB available RAM'
    [ "$was_running" = 1 ] || die 'existing service must be running'
    [ -s /etc/config/owrtremote ] || die 'current UCI missing'
    [ ! -e /etc/owrt-remote/belt-pending-stage ] || die 'recover the earlier Belt transaction first'
    [ ! -d /tmp/owrt-remote-control/worker-lock ] &&
        [ ! -d /tmp/owrt-remote-control/dispatch-lock ] || die 'Xray or VPS host command is active'
    [ -z "$(uci -q changes owrtremote)" ] || die 'unsaved router settings'
    [ -x /etc/init.d/owrt-remote-logs ] && [ -r /usr/lib/owrt-remote/logs.sh ] || die 'existing log service missing'
    [ ! -e /etc/owrt-remote/control/stopped ] || die 'Xray was stopped by operator'
    hub="$(pilot_uci hub_url)"
    case "$hub" in https://*) ;; *) die 'existing HTTPS Hub URL required' ;; esac
    host="$(pilot_uci vps_host)"
    port="$(pilot_uci vps_port)"
    case "$port" in ''|*[!0-9]*) die 'invalid VPS port' ;; esac
    [ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die 'invalid VPS port'
    [ -n "$host" ] || die 'VPS host missing'
    xray_config="$(pilot_uci xray_config || printf /etc/xray/owrt-remote-client.json)"
    xray_bin="$(pilot_uci xray_bin || printf /usr/bin/xray)"
    case "$xray_config" in /etc/xray/*) ;; *) die 'unexpected Xray configuration path' ;; esac
    safe "$xray_config"
    [ -s "$xray_config" ] && [ -x "$xray_bin" ] || die 'installed Xray or active JSON missing'
    case "$(pilot_uci vps_transport || true)" in
        ''|tcp) trial_network=tcp ;;
        ws) trial_network=ws ;;
        *) die 'the current transport is outside the Belt TCP/WSS profiles' ;;
    esac
    trial_security="$(pilot_xray_value "$xray_config" vps-interconn streamSettings.security)"
    trial_sni=''; trial_path=''
    case "$trial_network:$trial_security" in
        ws:tls)
            trial_sni="$(pilot_uci tls_server_name || pilot_uci vps_sni)"
            trial_path="$(pilot_uci vps_ws_path || printf /owrt-ws/)"
            ;;
        tcp:tls) trial_sni="$(pilot_uci tls_server_name || printf '%s' "$host")" ;;
        tcp:none)
            local pin
            pin="$(printf '%s\n' "$host" "$port" "$(pilot_uci vless_uuid)" "$(pilot_uci ssh_vless_uuid)" | sha256sum | awk '{print $1}')"
            [ "$(cat /etc/owrt-remote/belt-legacy-tcp.sha256 2>/dev/null || true)" = "$pin" ] &&
                [ "$(pilot_uci vps_transport || true)" = tcp ] || die 'this exact TCP Legacy profile requires prior local authorization'
            ;;
        *) die 'working Xray security does not match the supported profile' ;;
    esac
    first_uuid="$(pilot_uci vless_uuid)"
    [ "$first_uuid" != "$(pilot_uci ssh_vless_uuid)" ] || die 'LuCI and SSH identities must differ'
    for endpoint in vps-interconn vps-ssh-interconn; do
        if [ "$endpoint" = vps-interconn ]; then
            uuid="$first_uuid"; tag="$(pilot_uci reverse_tag || printf reverse-in)"
        else
            uuid="$(pilot_uci ssh_vless_uuid)"
            tag="$(pilot_uci ssh_reverse_tag || printf '%s-ssh' "$(pilot_uci reverse_tag || printf reverse-in)")"
        fi
        [ -n "$uuid" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.id)" = "$uuid" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.address)" = "$host" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.reverse.tag)" = "$tag" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.port)" = "$port" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.network)" = "$trial_network" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.security)" = "$trial_security" ] || die 'running Xray profile differs'
        if [ "$trial_security" = tls ]; then
            tls="$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.tlsSettings.allowInsecure || true)"
            [ -n "$trial_sni" ] && [ "${tls:-false}" = false ] &&
                [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.tlsSettings.serverName)" = "$trial_sni" ] || die 'existing TLS profile differs'
        fi
        if [ "$trial_network" = ws ]; then
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.wsSettings.path)" = "$trial_path" ] || die 'existing WS path differs'
        fi
    done
    uci_sha="$(digest /etc/config/owrtremote)"
    xray_sha="$(digest "$xray_bin")"
    json_sha="$(digest "$xray_config")"
    pilot_check_heartbeat /usr/sbin/owrt-remote || die 'existing agent HTTPS heartbeat failed'
    printf 'BELT_PREFLIGHT=%s %s %s %s/%s\n' "$version" "$arch" "$manager" "$trial_network" "$trial_security"
    printf 'BELT_PROFILE=%s %s %s\n' "$json_sha" "$trial_network" "$trial_security"
}

pilot_check_heartbeat() {
    local child guard rc
    "$1" heartbeat >"$lock/heartbeat.json" 2>/dev/null &
    child=$!
    (
        sleep 20 &
        timer=$!
        trap 'kill "$timer" 2>/dev/null || true; exit 0' TERM
        wait "$timer"
        kill -TERM "$child" 2>/dev/null || true
    ) &
    guard=$!
    rc=0
    wait "$child" || rc=$?
    kill "$guard" 2>/dev/null || true
    wait "$guard" 2>/dev/null || true
    [ "$rc" = 0 ] &&
        [ "$(jsonfilter -i "$lock/heartbeat.json" -e '@.ok')" = true ] &&
        [ "$(jsonfilter -i "$lock/heartbeat.json" -e '@.heartbeat_ignored')" != true ]
}

pilot_backup() {
    cp -p /etc/config/owrtremote "$backup/owrtremote"
    cp -p "$xray_config" "$backup/client.json"
    printf '%s\n' "$xray_config" >"$backup/client.path"
    "$xray_bin" version >"$backup/xray-version"
    printf '%s\n' "$xray_sha" >"$backup/xray-binary.sha256"
    files=''
    for folder in /overlay/owrt-remote/logs /etc/owrt-remote/logs /tmp/owrt-remote-log-runtime/fallback; do
        if [ -d "$folder" ]; then
            safe "$folder"
            files="$files ${folder#/}"
        fi
    done
    if [ -n "$files" ]; then
        local used available
        used=$(cd / && du -sk $files | awk '{sum += $1} END {print sum}')
        available=$(df -Pk /etc | awk 'END {print $4}')
        [ "$available" -gt "$((used + 4096))" ] || die 'insufficient flash for journal backup'
        tar -C / -cf "$backup/global-logs.tar" $files
    fi
    (cd "$backup" && sha256sum owrtremote client.json client.path xray-version xray-binary.sha256 > runtime.sha256 &&
        if [ -f global-logs.tar ]; then sha256sum global-logs.tar >>runtime.sha256; fi)
}

pilot_restore() {
    local path token saved config tmp
    (cd "$backup" && sha256sum -c runtime.sha256 >/dev/null) || return 1
    path="$(cat "$backup/client.path")" || return 1
    case "$path" in /etc/xray/*) ;; *) return 1 ;; esac
    safe "$path"
    config=/etc/config/owrtremote
    safe "$config"
    if [ "$(digest "$config")" != "$(digest "$backup/owrtremote")" ]; then
        token="$(pilot_uci hub_token)" || return 1
        case "$token" in ''|*[!A-Za-z0-9._~-]*) return 1 ;; esac
        tmp="$(mktemp -d /etc/config/.belt-restore.XXXXXX)" || return 1
        (
            trap 'rm -rf "$tmp"' EXIT
            # Use a distinct package name so libuci cannot load ordinary
            # owrtremote deltas into the private recovery copy.
            mkdir "$tmp/changes" && cp -p "$backup/owrtremote" "$tmp/belt_recovery" || exit 1
            saved="$(uci -c "$tmp" -t "$tmp/changes" -q get belt_recovery.main.hub_token)" || exit 1
            if [ "$saved" != "$token" ]; then
                printf "set belt_recovery.main.hub_token='%s'\n" "$token" |
                    uci -c "$tmp" -t "$tmp/changes" -q batch || exit 1
                uci -c "$tmp" -t "$tmp/changes" -q commit belt_recovery || exit 1
            fi
            [ "$(uci -c "$tmp" -q get belt_recovery.main.hub_token)" = "$token" ] || exit 1
            mv -f "$tmp/belt_recovery" "$config"
        ) || return 1
    fi
    cp -p "$backup/client.json" "$path.belt-old" && mv -f "$path.belt-old" "$path" || return 1
    [ "$(digest "$path")" = "$(digest "$backup/client.json")" ]
}

pilot_confirm() {
    local count limit
    limit=${BELT_ACCEPTANCE_SECONDS:-180}
    case "$limit" in ''|*[!0-9]*) die 'invalid acceptance window' ;; esac
    [ "${#limit}" -le 3 ] && [ "$limit" -ge 60 ] && [ "$limit" -le 600 ] || die 'acceptance window outside 60–600 seconds'
    count=0
    rm -f "$lock/approve"
    : >"$lock/belt-awaiting"
    printf '%s\n' 'Проверьте LuCI и SSH через HUB, затем подтвердите по локальному SSH.'
    while [ "$count" -lt "$limit" ] && [ ! -f "$lock/approve" ] && [ ! -f "$lock/belt-cancel" ]; do
        sleep 5
        count=$((count + 5))
    done
    [ -f "$lock/approve" ] && [ ! -f "$lock/belt-cancel" ] &&
        pilot_check_heartbeat /usr/sbin/owrt-remote &&
        [ "$(jsonfilter -i "$lock/heartbeat.json" -e '@.router.status.belt_applied_profile.network')" = "$trial_network" ] &&
        [ "$(jsonfilter -i "$lock/heartbeat.json" -e '@.router.status.belt_applied_profile.security')" = "$trial_security" ] &&
        [ "$(digest "$xray_config")" = "$json_sha" ] &&
        [ "$(digest /etc/config/owrtremote)" = "$uci_sha" ] &&
        [ "$(digest "$xray_bin")" = "$xray_sha" ] && [ ! -f "$lock/belt-cancel" ] ||
        die 'no reverse acceptance or no valid heartbeat; restoring old agent'
}

pilot_arm_recovery() {
    local helper link marker boot parked
    helper=/etc/init.d/owrt-remote-belt-recover
    link=/etc/rc.d/S96owrt-remote-belt-recover
    marker=/etc/owrt-remote/belt-pending-stage
    case "$stage" in /root/*) ;; *) die 'power-safe staging requires a persistent directory under /root' ;; esac
    [ "$(readlink -f "$stage")" = "$stage" ] || die 'staging directory is not canonical'
    safe "$helper"; safe "$marker"
    [ ! -e "$marker" ] || die 'recover the earlier Belt transaction first'
    # Replace the previously installed helper only while no transaction is armed.
    cp "$stage/recovery.sh" "$helper.belt-new"
    chmod 755 "$helper.belt-new"
    mv -f "$helper.belt-new" "$helper"
    if [ -L "$link" ]; then
        [ "$(readlink "$link")" = ../init.d/owrt-remote-belt-recover ] || die 'conflicting Belt recovery boot link'
    elif [ -e "$link" ]; then
        die 'conflicting Belt recovery boot entry'
    else
        ln -s ../init.d/owrt-remote-belt-recover "$link"
    fi
    boot=/etc/rc.d/S99owrt-remote
    parked=/etc/rc.d/.belt-S99owrt-remote
    [ ! -e "$parked" ] && [ ! -L "$parked" ] || die 'existing parked agent boot entry'
    if [ -e "$boot" ] || [ -L "$boot" ]; then
        [ -L "$boot" ] && [ "$(readlink "$boot")" = ../init.d/owrt-remote ] || die 'unexpected agent boot entry'
    fi
    printf '%s\n' "$stage" >"$marker.new"
    mv -f "$marker.new" "$marker"
    sync
    if [ -L "$boot" ]; then mv "$boot" "$parked"; fi
    sync
}

pilot_finish_recovery() {
    local boot parked
    boot=/etc/rc.d/S99owrt-remote
    parked=/etc/rc.d/.belt-S99owrt-remote
    if [ -e "$parked" ] || [ -L "$parked" ]; then
        [ -L "$parked" ] && [ "$(readlink "$parked")" = ../init.d/owrt-remote ] || return 1
        [ ! -e "$boot" ] && [ ! -L "$boot" ] || return 1
        mv "$parked" "$boot" || return 1
        sync || return 1
    fi
    rm -f /etc/owrt-remote/belt-pending-stage
}
