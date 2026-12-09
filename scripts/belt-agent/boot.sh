# Included in the signed Router Orchestrator agent. Store the identity separately from the
# compressed payload so a different, internally consistent cache cannot win.
belt_pin=/etc/owrt-remote/belt-xray-boot.identity

belt_boot_error() { log "Router Orchestrator Xray boot: $*"; return 1; }

# BusyBox/OpenWrt need not ship stat. Reject a pre-created writable tmp
# directory or executable before any hash/check/exec sequence.
belt_boot_owned() {
    [ ! -L "$1" ] && LC_ALL=C ls -nd "$1" | awk -v owner="$(id -u)" 'NR==1 {
        ok=($3==owner && substr($1,6,1)!="w" && substr($1,9,1)!="w")
    } END {exit !ok}'
}

belt_runtime_safe() {
    local dir="$(xray_runtime_dir)"
    if [ ! -e "$dir" ]; then
        [ ! -L "$dir" ] && (umask 077; mkdir "$dir") || [ -d "$dir" ] || return 1
    fi
    [ -d "$dir" ] && [ "$(readlink -f "$dir")" = "$dir" ] && belt_boot_owned "$dir"
}

belt_boot_path() {
    case "$1" in
        /tmp/owrt-xray/xray|/tmp/owrt-xray/xray_softfloat|/tmp/xray|/tmp/xray_softfloat)
            return 0 ;;
        /*) case "$1" in *[!A-Za-z0-9._/-]*|*/../*|*/./*|*//*|*/..|*/.) return 1 ;; esac ;;
        *) return 1 ;;
    esac
    local fs
    fs="$(xray_cache_mount "$1" | awk '{print $2}')"
    case "$fs" in squashfs|ubifs|jffs2|ext[234]|f2fs|btrfs) return 0 ;;
        overlay|overlayfs) xray_cache_dir >/dev/null ;;
        *) belt_boot_error 'unverified persistent executable path' ;;
    esac
}

belt_cache_store() {
    local store parent
    store="$(xray_cache_dir)" || return 1
    parent="$store"
    while [ "$parent" != / ] && [ -n "$parent" ]; do
        [ ! -L "$parent" ] || return 1
        parent="${parent%/*}"
    done
    printf '%s' "$store"
}

belt_boot_identity() {
    [ -s "$belt_pin" ] && [ ! -L "$belt_pin" ] || return 1
    read -r sha size path extra <"$belt_pin" || return 1
    case "$sha" in ''|*[!0-9a-f]*) return 1 ;; esac
    case "$size" in ''|*[!0-9]*|0*) return 1 ;; esac
    [ "${#sha}" = 64 ] && [ "${#size}" -le 8 ] && [ "$size" -le 67108864 ] &&
        [ -z "$extra" ] && belt_boot_path "$path"
}

belt_boot_resources() {
    local phase="$1" ram="$2" temp="$3" flash="$4" store="$5" mem free_tmp free_flash
    mem="$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo)"
    free_tmp="$(df -Pk /tmp | awk 'END {print $4}')"
    free_flash="$(df -Pk "$store" | awk 'END {print $4}')"
    if awk -v m="$mem" -v t="$free_tmp" -v f="$free_flash" -v r="$ram" -v s="$temp" -v d="$flash" \
        'BEGIN {exit !(m ~ /^[0-9]+$/ && t ~ /^[0-9]+$/ && f ~ /^[0-9]+$/ && m>=r && t>=s && f>=d)}'; then
        return 0
    fi
    belt_boot_error "RO_RESOURCES [$phase] KiB RAM ${mem:-?}/$ram, tmpfs ${free_tmp:-?}/$temp, Flash ${free_flash:-?}/$flash (available/required). Free resources and retry without removing the verified Xray cache."
}

belt_boot_capacity() {
    local kib
    kib=$(( ($1 + 1023) / 1024 + 4096 ))
    belt_boot_resources "${2:-restore}" "$kib" "$kib" 0 /etc
}

belt_boot_cache_valid() {
    local gz="$1" sha="$2" size="$3"
    [ -f "$gz" ] && [ ! -L "$gz" ] && [ "$(wc -c <"$gz")" -le 16777216 ] &&
        gzip -t "$gz" && [ "$(gzip -dc "$gz" | head -c "$((size + 1))" | sha256sum | cut -d' ' -f1)" = "$sha" ]
}

# check is read-only. seal is called under the signed transaction lock, before
# any agent/service mutation. A missing pin may only be enrolled from the
# current procd executable (or the independently authenticated fresh payload).
belt_boot_prepare() (
    action="$1"
    strict=0
    copy=flash
    if [ "$action" = verify ]; then
        strict=1
        action=check
        [ -f "$belt_pin" ] && [ ! -L "$belt_pin" ] ||
            { belt_boot_error 'verified boot identity missing'; return 1; }
    fi
    path="$(xray_bin_path)"
    if [ "$action" = fresh-check ]; then path=/tmp/belt-mobile-xray/core; fi
    { [ "$action" = fresh-check ] || belt_boot_path "$path"; } && [ -f "$path" ] && [ -x "$path" ] || return 1
    if [ "$action" != check ] && [ "$action" != fresh-check ] || [ -e "$(xray_runtime_dir)" ]; then
        belt_runtime_safe || { belt_boot_error 'unsafe Xray runtime directory'; return 1; }
    fi
    case "$path" in /tmp/*) belt_boot_owned "$path" || return 1 ;; esac
    sha="$(xray_digest "$path")" || return 1
    size="$(wc -c <"$path" | tr -d ' ')"
    [ "$size" -gt 0 ] && [ "$size" -le 67108864 ] || return 1
    if [ -e "$belt_pin" ] || [ -L "$belt_pin" ]; then
        original="$sha $size $path"
        belt_boot_identity && [ "$sha $size $path" = "$original" ] ||
            { belt_boot_error 'installed binary differs from the enrolled boot identity'; return 1; }
    fi
    if [ "$action" != fresh ] && [ "$action" != fresh-check ] && [ "$action" != recovery ]; then
        pid="$(ubus call service list '{"name":"owrt-remote"}' | jsonfilter -e '@["owrt-remote"].instances.xray.pid')"
        case "$pid" in ''|0|*[!0-9]*) belt_boot_error 'running procd Xray PID unavailable'; return 1 ;; esac
        [ "$(xray_digest "/proc/$pid/exe")" = "$sha" ] &&
            tr '\000' '\n' <"/proc/$pid/cmdline" | grep -Fxq -- "$(uci_get xray_config /etc/xray/owrt-remote-client.json)" ||
            { belt_boot_error 'running Xray does not match the binary and active configuration'; return 1; }
    else
        [ "$sha" = "$2" ] || return 1
    fi
    case "$path" in /tmp/*)
        [ ! -L "$path" ] && [ "$(readlink -f "${path%/*}")" = "${path%/*}" ] || return 1
        # Only Fresh needs capacity for a second executable here. Ordinary
        # verification reads the existing bytes and streams the cache to SHA256.
        case "$action" in fresh|fresh-check) belt_boot_capacity "$size" "$action" || return 1 ;; esac
        store="$(belt_cache_store)" || { belt_boot_error 'no verified persistent cache filesystem'; return 1; }
        cache="$store/belt-xray.$sha.gz"
        found=0
        for cached in "$store"/*."$sha".gz; do
            if belt_boot_cache_valid "$cached" "$sha" "$size"; then found=1; break; fi
        done
        copy=compressed
        if [ "$found" = 0 ]; then
            [ "$strict" = 0 ] || { belt_boot_error 'exact boot cache missing or corrupt'; return 1; }
            copy=planned
            # Keep the original cold-restore budget when enrolling a new
            # persistent copy instead of relying on an already verified cache.
            belt_boot_capacity "$size" cache-enrollment || return 1
            compressed="$(gzip -c "$path" | wc -c)"
            parent="$store"
            while [ ! -d "$parent" ]; do parent="${parent%/*}"; done
            [ "$compressed" -gt 0 ] && [ "$compressed" -le 16777216 ] &&
                belt_boot_resources cache-enrollment 0 0 "$(( (compressed+1023)/1024 + 2048 ))" "$parent" ||
                { belt_boot_error 'cannot stage the compressed exact boot copy'; return 1; }
            if [ "$action" != check ] && [ "$action" != fresh-check ]; then
                xray_bootstrap_lock || return 1
                trap 'xray_bootstrap_unlock' EXIT
                xray_cache_save "$path" "$sha" && belt_boot_cache_valid "$cache" "$sha" "$size" ||
                    { belt_boot_error 'verified cache publication failed'; return 1; }
            fi
        fi ;;
    esac
    { [ "$action" != check ] && [ "$action" != fresh-check ]; } || { printf 'BELT_BOOT_PREFLIGHT=%s %s\nBELT_BOOT_COPY=%s\n' "$sha" "$size" "$copy"; return 0; }
    [ "$(xray_digest "$path")" = "$sha" ] || return 1
    if [ ! -f "$belt_pin" ]; then
        umask 077
        tmp="$(mktemp "$belt_pin.XXXXXX")" || return 1
        printf '%s %s %s\n' "$sha" "$size" "$path" >"$tmp" && sync &&
            mv -f "$tmp" "$belt_pin" && sync || { rm -f "$tmp"; return 1; }
    fi
)

# During a trial a missing or changed executable is a failed trial. During
# boot and early rollback only the exact pinned bytes may repopulate tmpfs.
belt_boot_ready() (
    mode="$1"
    belt_boot_identity || { belt_boot_error 'missing or damaged boot identity'; return 1; }
    belt_runtime_safe || { belt_boot_error 'unsafe Xray runtime directory'; return 1; }
    if [ -e "$path" ] || [ -L "$path" ]; then
        case "$path" in /tmp/*) belt_boot_owned "$path" || return 1 ;; esac
        [ -x "$path" ] && [ "$(xray_digest "$path")" = "$sha" ] ||
            { belt_boot_error 'installed Xray checksum differs'; return 1; }
    else
        [ "$mode" != trial ] || { belt_boot_error 'trial Xray is missing'; return 1; }
        case "$path" in /tmp/*) ;; *) belt_boot_error 'pinned Flash binary missing'; return 1 ;; esac
        dir="${path%/*}"
        [ ! -L "$dir" ] && { [ ! -e "$dir" ] || [ "$(readlink -f "$dir")" = "$dir" ]; } || return 1
        belt_cache_store >/dev/null && belt_boot_capacity "$size" && xray_bootstrap_lock || return 1
        trap 'xray_bootstrap_unlock' EXIT
        if [ ! -e "$path" ] && [ ! -L "$path" ]; then
            xray_cache_restore "$sha" "$path" "$size" ||
                { belt_boot_error 'exact boot cache missing or corrupt'; return 1; }
        fi
    fi
    [ "$(xray_bin_path)" = "$path" ] && [ "$(xray_digest "$path")" = "$sha" ]
)

# Reuse historical JSON byte-for-byte when the transaction's validated UCI
# and JSON are still active. Re-evaluate the selected WAN and resolved address
# on every WAN Direct start. An authorized host/interface change uses the
# normal generator. This witness contains no credentials.
belt_boot_profile() (
    config="$(uci_get xray_config /etc/xray/owrt-remote-client.json)"
    witness="$belt_pin.profile"
    uci_sha="$(xray_digest /etc/config/owrtremote)" && json_sha="$(xray_digest "$config")" || return 1
    if [ "$1" = remember ]; then
        [ "$uci_sha" = "$2" ] && [ "$json_sha" = "$3" ] || return 1
        umask 077
        temp="$(mktemp "$witness.XXXXXX")" || return 1
        trap 'rm -f "$temp"' EXIT
        printf '%s %s\n' "$uci_sha" "$json_sha" >"$temp" && sync && mv -f "$temp" "$witness" && sync
        return
    fi
    [ ! -L "$witness" ] && [ -f "$witness" ] && [ "$(cat "$witness")" = "$uci_sha $json_sha" ] &&
        [ -z "$(uci -q changes owrtremote)" ] || return 1
    if [ "$(belt_profile_value "$config" vps-interconn streamSettings.security)" = none ]; then
        belt_tcp_enrolled || return 1
    fi
    if truthy "$(uci_get wan_direct 0)"; then
        wan_prepare >&2 || return 1
        address="$(wan_resolve_host "$(uci_get vps_host '')")" && device="$(wan_device)" || return 1
        [ -n "$address" ] && [ -n "$device" ] || return 1
        for tag in vps-interconn vps-ssh-interconn; do
            [ "$(belt_profile_value "$config" "$tag" settings.address)" = "$address" ] &&
                [ "$(belt_profile_value "$config" "$tag" streamSettings.sockopt.interface)" = "$device" ] || return 1
        done
    fi
    validate_xray_config "$config" && printf '%s' "$config"
)

# Local Owner-authorized repair. Authentication and the historical profile
# are checked by the mobile handshake before entering this path. Never start
# a core solely on the strength of the digest in its own cache filename.
belt_recovery_core() (
    [ ! -e /etc/owrt-remote/control/stopped ] || return 1
    if [ -e "$belt_pin" ] || [ -L "$belt_pin" ]; then
        belt_boot_ready restore || return 1
        belt_boot_identity || return 1
    else
        case "$(xray_openwrt_info arch)" in
            aarch64_cortex-a53) sha=2cf594abb603c59a4bcf664bdf87b9638bf50a966578eba1e8143a547b8da179 ;;
            mipsel_24kc) sha=75baf0b1eedb3262d68783dbd75e6bcb468fdf13ec63f4ca72f95f52fc95da34 ;;
            *) belt_boot_error 'no reviewed historical Xray digest for this ABI'; return 1 ;;
        esac
        path="$(xray_bin_path)"
        if [ ! -e "$path" ]; then
            case "$path" in /tmp/owrt-xray/xray|/usr/bin/xray) path=/tmp/owrt-xray/xray ;; *) return 1 ;; esac
            store="$(belt_cache_store)" || return 1
            set -- "$store"/*.gz
            [ "$#" = 1 ] && [ -f "$1" ] && belt_boot_owned "$1" || { belt_boot_error 'ambiguous historical cache'; return 1; }
            case "$1" in *."$sha".gz) ;; *) return 1 ;; esac
            [ "$(wc -c <"$1")" -le 16777216 ] || return 1
            size="$(gzip -dc "$1" | head -c 67108865 | wc -c)"
            [ "$size" -gt 0 ] && [ "$size" -le 67108864 ] && belt_boot_capacity "$size" &&
                belt_runtime_safe && belt_boot_cache_valid "$1" "$sha" "$size" && xray_bootstrap_lock || return 1
            trap 'xray_bootstrap_unlock' EXIT
            [ ! -e "$path" ] && [ ! -L "$path" ] && xray_cache_restore "$sha" "$path" "$size" || return 1
            xray_bootstrap_unlock
            trap - EXIT
        fi
        [ "$(xray_digest "$path")" = "$sha" ] || { belt_boot_error 'historical executable identity is unknown'; return 1; }
    fi
    [ "$(xray_bin_path)" = "$path" ] && belt_boot_prepare recovery "$sha"
)
