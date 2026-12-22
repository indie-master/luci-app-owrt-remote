# Hooks for the existing installer, used only for the fixed local mobile stage.
mobile_root=/root/.belt-mobile
fresh=0
if [ "$stage" = "$mobile_root/bundle" ] && [ -z "$ROOT" ] &&
    [ "$(cat "$mobile_root/mode" 2>/dev/null)" = fresh ]; then fresh=1; fi

fresh_paths() {
    printf '%s\n' /etc/config/owrtremote /etc/xray/owrt-remote-client.json /tmp/owrt-xray/xray \
        /etc/owrt-remote/belt-xray-boot.identity /etc/owrt-remote/belt-xray-boot.identity.profile /etc/owrt-remote/belt-release-sequence
}
fresh_preflight() {
    local path
    [ "$stage" = /root/.belt-mobile/bundle ] && [ "$was_running" = 0 ] || die 'fresh install requires an unused device'
    pilot_platform
    for path in $paths; do
        [ ! -e "/$path" ] && [ ! -L "/$path" ] || die "existing component /$path"
    done
    for path in $(fresh_paths) /etc/owrt-remote/belt-agent-public-key.pem /etc/owrt-remote/control \
        /etc/rc.d/S99owrt-remote /etc/rc.d/K10owrt-remote /etc/rc.d/S98owrt-remote-logs /etc/rc.d/K11owrt-remote-logs \
        /etc/init.d/owrt-remote-belt-recover /etc/rc.d/S96owrt-remote-belt-recover \
        /etc/owrt-remote/belt-pending-stage /etc/owrt-remote/logs /overlay/owrt-remote/logs \
        /tmp/owrt-remote-logs /tmp/owrt-remote-log-runtime /tmp/owrt-remote-control; do
        safe "$path"
        [ ! -e "$path" ] || die "existing state $path"
    done
    [ -s "$stage/fresh-uci" ] && [ -s "$stage/fresh-client.json" ] &&
        [ -x /tmp/belt-mobile-xray/core ] || die 'fresh payload incomplete'
    [ "$(digest /tmp/belt-mobile-xray/core)" = "$(cat "$stage/fresh-core.sha256")" ] || die 'fresh core changed'
    sh "$stage/files/usr/sbin/owrt-remote" belt-fresh-check "$(cat "$stage/fresh-core.sha256")" ||
        die 'fresh Xray cannot survive a cold boot'
    [ ! -x "$(xray_bin_path)" ] || die 'existing Xray requires operator review'
    trial_network=ws; trial_security=tls
    json_sha="$(digest "$stage/fresh-client.json")"
    pilot_baseline "$(digest "$stage/fresh-uci")" "$json_sha" "$(cat "$stage/fresh-core.sha256")"
    printf 'BELT_PROFILE=%s ws tls\n' "$json_sha"
}

# The LuCI panel has its own device-local credential, distinct from HUB auth.
fresh_panel_key() {
    local panel_key=/etc/owrt-remote/web.key tmp="$backup/web-key.tmp"
    safe "$panel_key"
    if [ -e "$panel_key" ]; then
        [ -f "$panel_key" ] && [ -s "$panel_key" ] && \
            LC_ALL=C ls -ldn "$panel_key" | awk '$1=="-rw-------" && $3=="0" {ok=1} END{exit !ok}' ||
            die 'unsafe or empty local panel key'
        return 0
    fi
    safe "$tmp"
    [ ! -e "$tmp" ] || die 'pending panel key'
    (umask 077; set -C; openssl rand -hex 16 >"$tmp") &&
        grep -Eq '^[0-9a-f]{32}$' "$tmp" || die 'cannot generate local panel key'
    digest "$tmp" >"$backup/web-key.sha256" || die 'cannot record local panel key ownership'
    sync
    ln "$tmp" "$panel_key" && rm -f "$tmp" || die 'cannot publish local panel key'
}

fresh_restore_panel_key() {
    local panel_key=/etc/owrt-remote/web.key
    safe "$panel_key"
    if [ -f "$backup/web-key.sha256" ] && [ -e "$panel_key" ]; then
        [ -f "$panel_key" ] && [ "$(digest "$panel_key")" = "$(cat "$backup/web-key.sha256")" ] || return 1
        rm -f "$panel_key" || return 1
    fi
    rm -f "$backup/web-key.tmp" "$backup/web-key.sha256"
}

fresh_apply() {
    local path
    for path in $(fresh_paths); do safe "$path"; [ ! -e "$path" ] || die 'fresh target changed'; done
    fresh_panel_key
    mkdir -p /etc/xray /tmp/owrt-xray
    xray_bin=/tmp/owrt-xray/xray
    xray_config=/etc/xray/owrt-remote-client.json
    xray_sha="$(cat "$stage/fresh-core.sha256")"
    ln /tmp/belt-mobile-xray/core "$xray_bin"
    for pair in 'mobile.key /etc/owrt-remote/belt-agent-public-key.pem' 'fresh-uci /etc/config/owrtremote' 'fresh-client.json /etc/xray/owrt-remote-client.json'; do
        set -- $pair
        safe "$2.belt-new"
        cp "$stage/$1" "$2.belt-new" && chmod 600 "$2.belt-new" && mv "$2.belt-new" "$2" || die 'fresh configuration failed'
    done
    sh "$stage/files/usr/sbin/owrt-remote" belt-boot-fresh "$xray_sha" || die 'exact fresh Xray is not recoverable'
    uci_sha="$(digest /etc/config/owrtremote)"
    trial_network=ws; trial_security=tls
    json_sha="$(digest "$xray_config")"
    sh "$stage/files/usr/sbin/owrt-remote" belt-boot-remember "$uci_sha" "$json_sha" || die 'fresh boot profile checkpoint failed'
}

fresh_restore() {
    local service path stamp target expected
    # Fresh preflight required the entire component inventory and its rc links
    # to be absent. Stop the new services before unlinking their signed code.
    for service in /etc/init.d/owrt-remote-logs /etc/init.d/owrt-remote; do
        if [ -x "$service" ]; then
            "$service" stop && "$service" disable || return 1
        fi
    done
    for pair in 'fresh-uci /etc/config/owrtremote' 'fresh-client.json /etc/xray/owrt-remote-client.json' 'mobile.key /etc/owrt-remote/belt-agent-public-key.pem'; do
        set -- $pair
        if [ -e "$2" ]; then
            cmp -s "$stage/$1" "$2" || return 1
            rm -f "$2" || return 1
        fi
        rm -f "$2.belt-new" || return 1
    done
    fresh_restore_panel_key || return 1
    expected="$(cat "$stage/fresh-core.sha256")" || return 1
    case "$expected" in ''|*[!0-9a-f]*) return 1 ;; esac
    [ "${#expected}" = 64 ] || return 1
    target=/tmp/owrt-xray/xray
    if [ -e "$target" ]; then
        [ "$(digest "$target")" = "$expected" ] && rm -f "$target" || return 1
    fi
    if [ -f /etc/owrt-remote/belt-xray-boot.identity ]; then
        read -r stamp size path </etc/owrt-remote/belt-xray-boot.identity
        [ "$stamp" = "$expected" ] && [ "$path" = "$target" ] &&
            rm -f /etc/owrt-remote/belt-xray-boot.identity || return 1
    fi
    if [ -e /etc/owrt-remote/belt-xray-boot.identity.profile ]; then
        [ "$(cat /etc/owrt-remote/belt-xray-boot.identity.profile)" = "$(digest "$stage/fresh-uci") $(digest "$stage/fresh-client.json")" ] &&
            rm -f /etc/owrt-remote/belt-xray-boot.identity.profile || return 1
    fi
    # These directories were required to be absent in fresh_preflight. Keep
    # any newly collected logs in the checked transaction backup on rollback.
    for path in /etc/owrt-remote/logs /overlay/owrt-remote/logs /tmp/owrt-remote-log-runtime /tmp/owrt-remote-logs; do
        [ ! -e "$path" ] || {
            safe "$path"
            target="$backup/fresh-$(printf '%s' "$path" | tr / _)"
            [ ! -e "$target" ] && mv "$path" "$target" || return 1
        }
    done
    : >"$backup/fresh-restored" || return 1
    # Record before arming whether the exact cache already existed.
    if [ -f "$backup/new-cache" ]; then
        read -r path <"$backup/new-cache"
        case "$path" in /overlay/owrt-remote/xray-cache/belt-xray."$expected".gz|/etc/owrt-remote/xray-cache/belt-xray."$expected".gz)
            rm -f "$path" || return 1 ;; *) return 1 ;; esac
    fi
}
