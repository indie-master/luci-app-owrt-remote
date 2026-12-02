pilot_uci() { uci -q get "owrtremote.main.$1"; }
pilot_xray_value() {
    jsonfilter -i "$1" -e "@.outbounds[@.tag=\"$2\"].$3" 2>/dev/null
}

pilot_preflight() {
    local tool host port transport uuid tag endpoint
    [ "$(id -u)" = 0 ] || die 'root required'
    for tool in uci ubus jsonfilter openssl curl sha256sum readlink tar nohup; do
        command -v "$tool" >/dev/null || die "required dependency missing: $tool"
    done
    grep -Eq "^DISTRIB_RELEASE='24\.10\.[0-9]+'$" /etc/openwrt_release || die 'expected OpenWrt 24.10'
    grep -Fxq "DISTRIB_TARGET='ramips/mt7621'" /etc/openwrt_release || die 'expected ramips/mt7621'
    [ "$(ubus call system board | jsonfilter -e '@.board_name')" = netis,n6 ] || die 'expected Netis N6'
    awk '/^MemAvailable:/ {exit !($2 >= 16384)}' /proc/meminfo || die 'less than 16 MiB available RAM'
    [ "$was_running" = 1 ] || die 'existing service must be running'
    [ -s /etc/config/owrtremote ] || die 'current UCI missing'
    [ -x /etc/init.d/owrt-remote-logs ] && [ -r /usr/lib/owrt-remote/logs.sh ] || die 'legacy log service missing'
    [ ! -e /etc/owrt-remote/control/stopped ] || die 'Xray was stopped by operator'
    hub="$(pilot_uci hub_url)"
    case "$hub" in https://*) ;; *) die 'existing HTTPS Hub URL required' ;; esac
    host="$(pilot_uci vps_host)"
    port="$(pilot_uci vps_port)"
    transport="$(pilot_uci vps_transport)"
    [ "$host:$port:$transport" = 'sprt-wrt.cdnvc.xyz:443:ws' ] || die 'existing Belt WSS pilot endpoint differs'
    xray_config="$(pilot_uci xray_config || printf /etc/xray/owrt-remote-client.json)"
    xray_bin="$(pilot_uci xray_bin || printf /usr/bin/xray)"
    case "$xray_config" in /etc/xray/*) ;; *) die 'unexpected Xray configuration path' ;; esac
    safe "$xray_config"
    [ -s "$xray_config" ] && [ -x "$xray_bin" ] || die 'installed Xray or active JSON missing'
    [ "$(pilot_uci vps_sni)" = "$host" ] &&
        [ "$(pilot_uci vps_ws_path)" = /owrt-ws/ ] &&
        [ "$(pilot_uci reverse_tag)" = reverse-in ] &&
        [ "$(pilot_uci ssh_reverse_tag)" = reverse-in-ssh ] || die 'existing SNI, path or reverse tags differ'
    for endpoint in vps-interconn vps-ssh-interconn; do
        if [ "$endpoint" = vps-interconn ]; then
            uuid="$(pilot_uci vless_uuid)"; tag="$(pilot_uci reverse_tag)"
        else
            uuid="$(pilot_uci ssh_vless_uuid)"; tag="$(pilot_uci ssh_reverse_tag)"
        fi
        [ -n "$uuid" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.id)" = "$uuid" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.reverse.tag)" = "$tag" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" settings.port)" = "$port" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.network)" = ws ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.security)" = tls ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.tlsSettings.serverName)" = "$host" ] &&
            [ "$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.wsSettings.path)" = /owrt-ws/ ] || die 'running WSS profile differs'
    done
    uci_sha="$(digest /etc/config/owrtremote)"
    xray_sha="$(digest "$xray_bin")"
    pilot_check_heartbeat /usr/sbin/owrt-remote || die 'existing agent HTTPS heartbeat failed'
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
    local path
    (cd "$backup" && sha256sum -c runtime.sha256 >/dev/null) || return 1
    path="$(cat "$backup/client.path")"
    case "$path" in /etc/xray/*) ;; *) return 1 ;; esac
    safe "$path"
    cp -p "$backup/client.json" "$path.belt-old" && mv -f "$path.belt-old" "$path" || return 1
    # Keep the live UCI and token, including an independently confirmed scoped token.
}

pilot_confirm() {
    local count
    count=0
    rm -f "$lock/approve"
    : >"$lock/belt-awaiting"
    printf '%s\n' 'Проверьте LuCI и SSH через HUB, затем подтвердите по локальному SSH.'
    while [ "$count" -lt 36 ]; do
        if [ -f "$lock/approve" ] && pilot_check_heartbeat /usr/sbin/owrt-remote &&
            [ "$(jsonfilter -i "$lock/heartbeat.json" -e '@.router.status.belt_applied_profile.network')" = ws ] &&
            [ "$(jsonfilter -i "$lock/heartbeat.json" -e '@.router.status.belt_applied_profile.security')" = tls ] &&
            [ "$(digest /etc/config/owrtremote)" = "$uci_sha" ] &&
            [ "$(digest "$xray_bin")" = "$xray_sha" ]; then
            return 0
        fi
        sleep 5
        count=$((count + 1))
    done
    die 'no reverse acceptance or no valid heartbeat; restoring old agent'
}
