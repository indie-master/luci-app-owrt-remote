pilot_uci() { uci -q get "owrtremote.main.$1"; }
pilot_xray_value() {
    jsonfilter -i "$1" -e "@.outbounds[@.tag=\"$2\"].$3" 2>/dev/null
}

uci_get() {
    local value
    value="$(pilot_uci "$1" || true)"
    printf '%s' "${value:-$2}"
}

pilot_expect() {
    [ "$(pilot_xray_value "$xray_config" "$endpoint" "$1")" = "$2" ] ||
        die "$endpoint: $1 mismatch"
}

pilot_profile() {
    local host="$1" port="$2" endpoint uuid tag first_uuid tls value
    local addresses="$1" address_source='UCI VPS host' expected_mark=0 device=''
    if truthy "$(uci_get wan_direct 0)"; then
        local WAN_STATE=/tmp/owrt-remote-wan
        local OWRT_REMOTE_WAN_INTERFACE='' OWRT_REMOTE_WAN_DNS=''
        local OWRT_REMOTE_ACTIVE_WAN_INTERFACE active dns family reply
        active="$(cat "$WAN_STATE/active-interface" 2>/dev/null)" ||
            die 'WAN Direct: active WAN interface unavailable'
        [ -n "$active" ] && [ "$(wan_select_interface)" = "$active" ] ||
            die 'WAN Direct: active WAN interface is no longer ready or configured'
        OWRT_REMOTE_ACTIVE_WAN_INTERFACE="$active"
        device="$(wan_device)" || die 'WAN Direct: active WAN device unavailable'
        expected_mark=$((PODKOP_BYPASS_MARK))
        if ! wan_ip_literal "$host"; then
            command -v nslookup >/dev/null || die 'WAN Direct: nslookup is unavailable'
            case "$host" in ''|-*|*[!a-zA-Z0-9_.-]*) die 'WAN Direct: invalid UCI VPS hostname' ;; esac
            dns="$(wan_dns_server)" || die 'WAN Direct: configured DNS resolver is invalid'
            case "$dns" in *:*) family=-6 ;; *) family=-4 ;; esac
            ip "$family" route get "$dns" 2>/dev/null | awk -v device="$device" '
                { for (i=1; i<NF; i++) if ($i=="dev" && $(i+1)==device) found=1 }
                END { exit !found }
            ' || die 'WAN Direct: DNS resolver is not routed through the active WAN device'
            reply="$(pilot_wan_lookup "$host" "$dns")"
            addresses="$(printf '%s\n' "$reply" | awk '$1=="ok" {print $2}')"
            [ -n "$addresses" ] || die "WAN Direct: DNS did not confirm an A record (${reply:-no_reply})"
            address_source='current WAN DNS answers'
        fi
    fi
    case "$(pilot_uci vps_transport || true)" in
        ''|tcp) trial_network=tcp ;;
        ws) trial_network=ws ;;
        *) die 'the current transport is outside the Router Orchestrator TCP/WSS profiles' ;;
    esac
    trial_security="$(pilot_xray_value "$xray_config" vps-interconn streamSettings.security || true)"
    trial_sni=''; trial_path=''
    case "$trial_network:$trial_security" in
        ws:tls)
            trial_sni="$(uci_get tls_server_name "$(uci_get vps_sni '')")"
            trial_path="$(uci_get vps_ws_path /owrt-ws/)"
            ;;
        tcp:tls) trial_sni="$(uci_get tls_server_name "$host")" ;;
        tcp:none)
            local pin
            pin="$(printf '%s\n' "$host" "$port" "$(pilot_uci vless_uuid)" "$(pilot_uci ssh_vless_uuid)" | sha256sum | awk '{print $1}')"
            [ "$(cat /etc/owrt-remote/belt-legacy-tcp.sha256 2>/dev/null || true)" = "$pin" ] &&
                [ "$(pilot_uci vps_transport || true)" = tcp ] || die 'this exact TCP Legacy profile requires prior local authorization'
            ;;
        *) die 'vps-interconn: streamSettings.security unsupported for the configured transport' ;;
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
        [ -n "$uuid" ] || die "$endpoint: settings.id missing in UCI"
        pilot_expect settings.id "$uuid"
        pilot_expect settings.reverse.tag "$tag"
        pilot_expect settings.port "$port"
        pilot_expect streamSettings.network "$trial_network"
        pilot_expect streamSettings.security "$trial_security"
        value="$(pilot_xray_value "$xray_config" "$endpoint" settings.address)" ||
            die "$endpoint: settings.address missing"
        if [ -z "$value" ] || [ "$(printf '%s\n' "$value" | wc -l)" -ne 1 ] ||
            ! printf '%s\n' "$addresses" | grep -Fxq -- "$value"; then
            die "$endpoint: settings.address differs from $address_source"
        fi
        value="$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.sockopt.mark || true)"
        [ "${value:-0}" = "$expected_mark" ] || die "$endpoint: streamSettings.sockopt.mark mismatch"
        value="$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.sockopt.interface || true)"
        [ "$value" = "$device" ] || die "$endpoint: streamSettings.sockopt.interface mismatch"
        if [ "$trial_security" = tls ]; then
            tls="$(pilot_xray_value "$xray_config" "$endpoint" streamSettings.tlsSettings.allowInsecure || true)"
            [ "${tls:-false}" = false ] || die "$endpoint: streamSettings.tlsSettings.allowInsecure mismatch"
            [ -n "$trial_sni" ] || die "$endpoint: TLS serverName missing in UCI"
            pilot_expect streamSettings.tlsSettings.serverName "$trial_sni"
        fi
        if [ "$trial_network" = ws ]; then
            pilot_expect streamSettings.wsSettings.path "$trial_path"
        fi
    done
}

pilot_platform() {
    version="$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" /etc/openwrt_release)"
    arch="$(sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" /etc/openwrt_release)"
    case "$version" in
        23.05.*|24.10.*) ;;
        *) die 'OpenWrt release outside the reviewed 23.05 and 24.10 families' ;;
    esac
    case "$arch" in ''|*[!A-Za-z0-9._-]*) die 'OpenWrt architecture not reported' ;; esac
}

pilot_preflight() {
    local tool host port version arch manager missing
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
    pilot_platform
    sh "$stage/files/usr/sbin/owrt-remote" ro-transaction-capacity || die 'RO_RESOURCES: transaction preflight'
    offline_core=0
    if [ "${repair:-0}" = 1 ]; then
        local state
        state="$(ubus call service list '{"name":"owrt-remote"}')" || die 'procd unavailable'
        if printf '%s' "$state" | jsonfilter -e '@["owrt-remote"].instances.*.running' | grep -Fxq true; then
            die 'Recovery requires a quiescent old service; use Migration for a running agent'
        fi
        [ ! -e /etc/owrt-remote/control/stopped ] && truthy "$(uci_get enabled 0)" || die 'agent manually stopped or disabled'
        offline_core=1
    elif [ "$stage" = /root/.belt-mobile/bundle ] && [ "$(cat /root/.belt-mobile/mode)" = migration ]; then
        local state
        state="$(ubus call service list '{"name":"owrt-remote"}')" || die 'procd unavailable'
        if ! printf '%s' "$state" | jsonfilter -e '@["owrt-remote"].instances.xray.running' | grep -Fxq true; then
            [ ! -e /etc/owrt-remote/control/stopped ] && truthy "$(uci_get enabled 0)" || die 'agent manually stopped or disabled'
            offline_core=1
        fi
    else [ "$was_running" = 1 ] || die 'existing service must be running'; fi
    if [ "$offline_core" = 1 ]; then
        sh "$stage/files/usr/sbin/owrt-remote" belt-recovery-core || die 'cannot verify previous core or cache'
    fi
    [ -s /etc/config/owrtremote ] || die 'current UCI missing'
    [ ! -e /etc/owrt-remote/belt-pending-stage ] || die 'recover the earlier Router Orchestrator transaction first'
    [ ! -d /tmp/owrt-remote-control/worker-lock ] &&
        [ ! -d /tmp/owrt-remote-control/dispatch-lock ] || die 'Xray or VPS host command is active'
    [ -z "$(uci -q changes owrtremote)" ] || die 'unsaved router settings'
    pilot_logs_state
    [ ! -e /etc/owrt-remote/control/stopped ] || die 'Xray was stopped by operator'
    hub="$(pilot_uci hub_url)"
    case "$hub" in https://*) ;; *) die 'existing HTTPS Hub URL required' ;; esac
    host="$(pilot_uci vps_host)"
    port="$(pilot_uci vps_port)"
    case "$port" in ''|*[!0-9]*) die 'invalid VPS port' ;; esac
    [ "${#port}" -le 5 ] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die 'invalid VPS port'
    [ -n "$host" ] || die 'VPS host missing'
    xray_config="$(pilot_uci xray_config || printf /etc/xray/owrt-remote-client.json)"
    xray_bin="$(xray_bin_path)"
    case "$xray_config" in /etc/xray/*) ;; *) die 'unexpected Xray configuration path' ;; esac
    safe "$xray_config"
    [ -s "$xray_config" ] && [ -x "$xray_bin" ] || die 'installed Xray or active JSON missing'
    [ "${offline_core:-0}" = 1 ] || sh "$stage/files/usr/sbin/owrt-remote" belt-boot-plan || die 'exact Xray boot recovery preflight failed'
    # Informational only: capture once and prevent custom builds reading stdin.
    pilot_xray_version="$("$xray_bin" version </dev/null 2>/dev/null |
        sed -n '1{/^Xray [0-9]/p;}')"
    printf '%s\n' "$pilot_xray_version" |
        sed -nE 's/^Xray[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+)([[:space:]].*)?$/BELT_XRAY_VERSION=\1/p'
    pilot_profile "$host" "$port"
    uci_sha="$(digest /etc/config/owrtremote)"
    xray_sha="$(digest "$xray_bin")"
    json_sha="$(digest "$xray_config")"
    pilot_baseline "$uci_sha" "$json_sha" "$xray_sha"
    pilot_log_paths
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

pilot_log_paths() {
    local folder used available
    files=''
    for folder in /tmp/owrt-remote-logs /overlay/owrt-remote/logs /etc/owrt-remote/logs /tmp/owrt-remote-log-runtime/fallback; do
        if [ -d "$folder" ]; then
            safe "$folder"
            files="$files ${folder#/}"
        fi
    done
    if [ -n "$files" ]; then
        used=$(cd / && du -sk $files | awk '{sum += $1} END {print sum}')
        available=$(df -Pk /etc | awk 'END {print $4}')
        [ "$available" -gt "$((used + 4096))" ] || die 'insufficient flash for journal backup'
    fi
}

# Only these two stock rc.common links belong to the journal. Keep exact
# pre-existing link targets, including dangling links on partial installs.
pilot_logs_state() {
    local link target
    log_service=/etc/init.d/owrt-remote-logs
    log_helper=/usr/lib/owrt-remote/logs.sh
    for target in "$log_service" "$log_helper"; do
        safe "$target"
        [ ! -e "$target" ] || [ -f "$target" ] || die 'unexpected Global Logs component type'
    done
    for link in /etc/rc.d/S98owrt-remote-logs /etc/rc.d/K11owrt-remote-logs; do
        if [ -e "$link" ] || [ -L "$link" ]; then
            case "$(readlink "$link")" in ../init.d/owrt-remote-logs|/etc/init.d/owrt-remote-logs) ;;
                *) die 'conflicting Global Logs boot entry' ;;
            esac
        fi
    done
    # Ask procd independently of the installed script (which may be missing).
    local instances
    instances="$(ubus call service list '{"name":"owrt-remote-logs"}')" || die 'Global Logs procd state unavailable'
    log_running=0
    if printf '%s' "$instances" | jsonfilter -e '@["owrt-remote-logs"].instances.*.running' | grep -Fxq true; then
        log_running=1
        [ -x "$log_service" ] && [ -r "$log_helper" ] || die 'running Global Logs has incomplete recovery components'
    fi
}

pilot_stop_logs() {
    local attempt=0
    if [ -x /etc/init.d/owrt-remote-logs ] && /etc/init.d/owrt-remote-logs running; then
        /etc/init.d/owrt-remote-logs stop || return 1
        while /etc/init.d/owrt-remote-logs running; do
            [ "$attempt" -lt 10 ] || return 1
            sleep 1
            attempt=$((attempt + 1))
        done
    fi
}

pilot_activate_logs() {
    local service=/etc/init.d/owrt-remote-logs
    if [ "$(cat "$backup/log-new")" = 1 ]; then
        "$service" enable || die 'could not enable Global Logs'
    fi
    if [ "$(cat "$backup/log-new")" = 1 ] || [ "$(cat "$backup/log-running")" = 1 ]; then
        # Historical migrate discards most of a RAM-only journal if Flash
        # storage is unavailable. Require successful lossless migration first.
        if [ -f /tmp/owrt-remote-logs/current.log ] || [ -f /tmp/owrt-remote-logs/previous.log ]; then
            local storage
            storage="$(sh /usr/lib/owrt-remote/logs.sh status)" || die 'Global Logs storage unavailable'
            printf '%s\n' "$storage" | grep -Fxq 'persistent=1' || die 'persistent storage required for the existing RAM journal'
            sh /usr/lib/owrt-remote/logs.sh migrate || die 'existing Global Logs journal migration failed'
        fi
        OWRT_BELT_TRANSACTION_START=1 "$service" start || die 'Global Logs did not start'
        local status attempt=0
        while [ "$attempt" -lt 10 ]; do
            status="$(ubus call service list '{"name":"owrt-remote-logs"}')" || die 'Global Logs procd state unavailable'
            if [ "$(printf '%s' "$status" | jsonfilter -e '@["owrt-remote-logs"].instances.journal.running')" = true ] &&
                [ "$(printf '%s' "$status" | jsonfilter -e '@["owrt-remote-logs"].instances.archive.running')" = true ]; then
                return 0
            fi
            sleep 1
            attempt=$((attempt + 1))
        done
        die 'Global Logs journal or archive worker failed to start'
    fi
}

pilot_verify_restored_service() {
    local state pid proc path attempt=0
    path="$(cat "$backup/client.path")" || return 1
    while [ "$attempt" -lt 20 ]; do
        state="$(ubus call service list '{"name":"owrt-remote"}')" || return 1
        pid="$(printf '%s' "$state" | jsonfilter -e '@["owrt-remote"].instances.xray.pid')"
        case "$pid" in ''|*[!0-9]*) ;; *)
            proc="/proc/$pid"
            if [ "$(printf '%s' "$state" | jsonfilter -e '@["owrt-remote"].instances.heartbeat.running')" = true ] &&
                [ "$(digest "$proc/exe")" = "$(cat "$backup/xray-binary.sha256")" ] &&
                tr '\000' '\n' <"$proc/cmdline" | grep -Fxq -- "$path"; then
                [ "$(digest "$backup/client.json")" = "$(digest "$path")" ]
                return $?
            fi ;;
        esac
        sleep 1
        attempt=$((attempt + 1))
    done
    return 1
}

pilot_restore_logs() {
    local link target
    for link in S98owrt-remote-logs K11owrt-remote-logs; do
        target="$(cat "$backup/$link")" || return 1
        case "$target" in ''|../init.d/owrt-remote-logs|/etc/init.d/owrt-remote-logs) ;; *) return 1 ;; esac
        if [ -L "/etc/rc.d/$link" ]; then
            case "$(readlink "/etc/rc.d/$link")" in ../init.d/owrt-remote-logs|/etc/init.d/owrt-remote-logs) ;; *) return 1 ;; esac
        elif [ -e "/etc/rc.d/$link" ]; then return 1
        fi
        if [ -n "$target" ]; then ln -sfn "$target" "/etc/rc.d/$link" || return 1
        else rm -f "/etc/rc.d/$link" || return 1
        fi
    done
    case "$(cat "$backup/log-running")" in
        0) pilot_stop_logs ;;
        1) OWRT_BELT_TRANSACTION_START=1 /etc/init.d/owrt-remote-logs start && /etc/init.d/owrt-remote-logs running ;;
        *) return 1 ;;
    esac
}

pilot_backup() {
    local link
    [ "${offline_core:-0}" = 1 ] || sh "$stage/files/usr/sbin/owrt-remote" belt-boot-seal || die 'no independently recoverable Xray; update stopped'
    sh "$stage/files/usr/sbin/owrt-remote" belt-boot-remember "$uci_sha" "$json_sha" || die 'boot profile checkpoint failed'
    pilot_logs_state
    printf '%s\n' "$log_running" >"$backup/log-running"
    if [ -x "$log_service" ]; then echo 0; else echo 1; fi >"$backup/log-new"
    if [ "${repair:-0}" = 1 ]; then
        if [ -L /etc/rc.d/S99owrt-remote ]; then echo 1; else echo 0; fi >"$backup/old-autostart"
    fi
    for link in S98owrt-remote-logs K11owrt-remote-logs; do
        readlink "/etc/rc.d/$link" >"$backup/$link" || [ ! -L "/etc/rc.d/$link" ]
    done
    pilot_log_paths
    pilot_protected >"$backup/protected" || die 'protected baseline unavailable'
    cp -p /etc/config/owrtremote "$backup/owrtremote"
    cp -p "$xray_config" "$backup/client.json"
    printf '%s\n' "$xray_config" >"$backup/client.path"
    printf '%s\n' "${pilot_xray_version:-unknown}" >"$backup/xray-version"
    printf '%s\n' "$xray_sha" >"$backup/xray-binary.sha256"
    if [ -n "$files" ]; then tar -C / -cf "$backup/global-logs.tar" $files; fi
    (cd "$backup" && sha256sum protected log-new log-running S98owrt-remote-logs K11owrt-remote-logs owrtremote client.json client.path xray-version xray-binary.sha256 > runtime.sha256 &&
        if [ -n "$files" ]; then sha256sum global-logs.tar >>runtime.sha256; fi)
}

# Restore lost tmpfs journals as units. A running or advanced journal
# keeps its current cursor. Never unpack over live files or process locks.
pilot_restore_ram_logs() (
    local folder archive scratch member file
    archive="$backup/global-logs.tar"
    grep -Eq '^[a-f0-9]{64}  global-logs[.]tar$' "$backup/runtime.sha256" || return 0
    scratch="$(mktemp -d /tmp/belt-logs.XXXXXX)" || return 1
    trap 'rm -rf "$scratch"' EXIT
    for folder in /tmp/owrt-remote-logs /tmp/owrt-remote-log-runtime/fallback; do
        member="${folder#/}"
        [ ! -e "$folder/current.log" ] && [ ! -e "$folder/previous.log" ] && [ ! -e "$folder/state" ] || continue
        tar -tf "$archive" | grep -Fxq "$member/" || continue
        safe "$folder"
        tar -xf "$archive" -C "$scratch" "$member" || return 1
        mkdir -p "$folder" || return 1
        for file in "$scratch/$member"/*; do
            [ -f "$file" ] && [ ! -L "$file" ] || continue
            case "${file##*/}" in
                current.log|previous.log|age|journal-id|total|sync-ack|sync-clear-ack|facts|heartbeat-ok|state|part.*) ;;
                *) continue ;;
            esac
            safe "$folder/${file##*/}"
            [ -e "$folder/${file##*/}" ] || cp -p "$file" "$folder/" || return 1
        done
    done
)

pilot_restore() {
    local path token saved config tmp
    (cd "$backup" && sha256sum -c runtime.sha256 >/dev/null) || return 1
    pilot_stop_logs && pilot_restore_ram_logs || return 1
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
    if [ "${stage:-}" = /root/.belt-mobile/bundle ]; then
        printf '%s\n' 'HUB автоматически проверяет heartbeat, LuCI и SSH.'
    else
        printf '%s\n' 'Проверьте LuCI и SSH через HUB, затем подтвердите по локальному SSH.'
    fi
    while [ "$count" -lt "$limit" ] && [ ! -f "$lock/approve" ] && [ ! -f "$lock/belt-cancel" ]; do
        if [ "${stage:-}" = /root/.belt-mobile/bundle ]; then
            local hub phase
            hub="$(cat /root/.belt-mobile/hub)" || return 1
            if curl -q --proto '=https' --silent --fail --connect-timeout 2 --max-time 16 --max-filesize 4096 \
                -H 'Content-Type: application/json' --data-binary @/root/.belt-mobile/request \
                -o "$lock/mobile-reply" "$hub/api/belt-mobile/probe"; then
                phase="$(jsonfilter -i "$lock/mobile-reply" -e '@.phase')"
                [ "$phase" != approved ] || : >"$lock/approve"
            fi
            rm -f "$lock/mobile-reply"
        fi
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
    ro_session_select || die 'cannot detach recovery watchdog'
    helper=/etc/init.d/owrt-remote-belt-recover
    link=/etc/rc.d/S96owrt-remote-belt-recover
    marker=/etc/owrt-remote/belt-pending-stage
    case "$stage" in /root/*) ;; *) die 'power-safe staging requires a persistent directory under /root' ;; esac
    [ "$(readlink -f "$stage")" = "$stage" ] || die 'staging directory is not canonical'
    safe "$helper"; safe "$marker"
    [ ! -e "$marker" ] || die 'recover the earlier Router Orchestrator transaction first'
    # Replace the previously installed helper only while no transaction is armed.
    cp "$stage/recovery.sh" "$helper.belt-new"
    chmod 755 "$helper.belt-new"
    mv -f "$helper.belt-new" "$helper"
    if [ -L "$link" ]; then
        [ "$(readlink "$link")" = ../init.d/owrt-remote-belt-recover ] || die 'conflicting Router Orchestrator recovery boot link'
    elif [ -e "$link" ]; then
        die 'conflicting Router Orchestrator recovery boot entry'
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
    local started
    started="$(awk '{print $22}' "/proc/$$/stat")"
    [ -n "$started" ] || die 'installer process identity unavailable'
    ro_session_exec -c '. "$1"; watch_installer "$2" "$3" "$4"' sh "$helper" "$$" "$stage" "$started" </dev/null >/dev/null 2>&1 &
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
    if [ "${repair:-0}" = 1 ] && [ "$(cat "$backup/old-autostart")" = 0 ]; then
        if [ "$action" = install ] && [ -f "$backup/complete" ]; then
            [ -L "$boot" ] || ln -s ../init.d/owrt-remote "$boot" || return 1
        elif [ -L "$boot" ]; then
            [ "$(readlink "$boot")" = ../init.d/owrt-remote ] && rm "$boot" || return 1
        fi
    fi
    rm -f /etc/owrt-remote/belt-pending-stage || return 1
    if [ "${fresh:-0}" = 1 ] && [ -f "$backup/fresh-restored" ]; then
        local link=/etc/rc.d/S96owrt-remote-belt-recover helper=/etc/init.d/owrt-remote-belt-recover
        [ "$(readlink "$link")" = ../init.d/owrt-remote-belt-recover ] &&
            cmp -s "$stage/recovery.sh" "$helper" && rm -f "$link" "$helper" || return 1
    fi
}

pilot_protected() {
    local path
    for path in /etc/config/network /etc/config/firewall /etc/config/podkop; do
        if [ -f "$path" ]; then sha256sum "$path" || return 1
        elif [ ! -e "$path" ] && [ ! -L "$path" ]; then printf 'absent  %s\n' "$path"
        else return 1; fi
    done
}

pilot_verify_snapshot() {
    (cd "$backup/files" && sha256sum -c ../snapshot.sha256 >/dev/null) || die 'agent backup verification failed'
    if [ "$fresh" != 1 ]; then
        (cd "$backup" && sha256sum -c runtime.sha256 >/dev/null) || die 'runtime backup verification failed'
    fi
    [ "$(pilot_protected)" = "$(cat "$backup/protected")" ] || die 'network, firewall or Podkop changed'
    [ "$(digest "$xray_config")" = "$json_sha" ] && [ "$(digest /etc/config/owrtremote)" = "$uci_sha" ] &&
        [ "$(digest "$xray_bin")" = "$xray_sha" ] || die 'active profile or executable changed'
    sh /usr/sbin/owrt-remote belt-boot-check || die 'cannot verify boot recovery after trial'
    printf '%s\n' 'BELT_BACKUP_AND_BASELINE_OK'
}


pilot_baseline() {
    local state fingerprint
    state="$(pilot_protected)" || die 'protected baseline unavailable'
    fingerprint="$(printf '%s\n' "$state" "$1" "$2" "$3" | sha256sum | cut -d' ' -f1)"
    [ -z "${BELT_EXPECTED_BASELINE:-}" ] || [ "$fingerprint" = "$BELT_EXPECTED_BASELINE" ] ||
        die 'protected baseline changed after audit'
    printf 'BELT_BASELINE=%s\n' "$fingerprint"
}
