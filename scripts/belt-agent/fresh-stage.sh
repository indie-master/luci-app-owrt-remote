# Runs from the signature-verified staged agent on an empty OpenWrt device.
belt_fresh_stage() (
    stage=$1
    [ "$stage" = /root/.belt-mobile/bundle ] && [ ! -e /etc/config/owrtremote ] || die 'Fresh: existing UCI or unexpected stage'
    offer=/root/.belt-mobile/offer
    [ "$(jsonfilter -i "$offer" -e '@.mode')" = fresh ] &&
        [ "$(jsonfilter -i "$offer" -e '@.config.transport_security')" = tls ] &&
        [ "$(jsonfilter -i "$offer" -e '@.config.vps_transport')" = ws ] || die 'Fresh: expected a WSS/TLS assignment'
    umask 077
    dir="$(mktemp -d "$stage/config.XXXXXX")" || return 1
    trap 'rm -rf "$dir"' EXIT
    mkdir "$dir/delta" && touch "$dir/owrtremote" || return 1
    (
        set -e
        printf '%s\n' 'set owrtremote.main=remote' 'set owrtremote.main.enabled=1' \
            'set owrtremote.main.xray_bin=/tmp/owrt-xray/xray'
        for key in id hub_token hub_url vps_host vps_host_mode vps_port vps_transport vps_sni \
            vps_ws_path transport_security tls_server_name vless_uuid ssh_vless_uuid reverse_tag ssh_reverse_tag \
            admin_host admin_port ssh_host ssh_port; do
            value="$(jsonfilter -i "$offer" -e "@.config.$key")"
            case "$value" in ''|*[!A-Za-z0-9_.:/~-]*) die "Fresh: invalid assignment field $key" ;; esac
            [ "$key" != id ] || key=router_id
            printf "set owrtremote.main.%s='%s'\n" "$key" "$value"
        done
        printf '%s\n' 'commit owrtremote'
    ) >"$dir/batch" || return 1
    uci -q -c "$dir" -t "$dir/delta" batch <"$dir/batch" || die 'Fresh: isolated UCI batch failed'
    OWRT_REMOTE_CONFIG_DIR="$dir" render_client_config --preview >"$stage/fresh-client.json" || die 'Fresh: profile generation failed'
    cp "$dir/owrtremote" "$stage/fresh-uci" || return 1
    # The catalog and its upstream public key are themselves in the verified Router Orchestrator inventory.
    catalog="$stage/files/etc/owrt-remote/xray-trusted-catalog"
    openssl pkeyutl -verify -pubin -inkey "$stage/files/etc/owrt-remote/xray-update-public-key.pem" -rawin \
        -in "$catalog" -sigfile "$catalog.sig" >/dev/null || return 1
    arch="$(xray_arch)" || return 1
    [ "$arch" = "$(xray_openwrt_info arch)" ] || die 'Fresh: installed ABI differs from release'
    case "$arch" in aarch64_cortex-a53|mipsel_24kc) ;; *) die 'Fresh: unsupported Xray ABI' ;; esac
    tag=v26.11.9
    asset="openwrt-xray_26.11.9-1_${arch}.ipk"
    digest="$(awk -v t="$tag" -v a="$asset" '$1==t && $2==a {print $3;n++} END{if(n!=1)exit 1}' "$catalog")" || return 1
    # IPK, inner archive, extracted Go binary and headroom during validation.
    awk '/^MemAvailable:/ && $2>=81920 {ok=1} END{exit !ok}' /proc/meminfo &&
        df -Pk /tmp | awk 'END{exit !($4>=81920)}' || { log 'Недостаточно RAM для извлечения Xray'; return 1; }
    temp="$(mktemp -d /tmp/belt-xray-package.XXXXXX)" || return 1
    trap 'rm -rf "$dir" "$temp"' EXIT
    if [ -f "/root/.belt-mobile/$asset" ] && [ ! -L "/root/.belt-mobile/$asset" ]; then
        # The same upstream signature, package ABI and binary checks apply to
        # an offline package placed by the local operator.
        ln -s "/root/.belt-mobile/$asset" "$temp/download" || return 1
    else
    curl -q --proto '=https' --proto-redir '=https' --location --fail --silent --show-error --connect-timeout 8 \
        --max-time 120 --max-filesize 33554432 -o "$temp/download" \
        "https://github.com/yichya/openwrt-xray/releases/download/$tag/$asset" || return 1
    fi
    [ "$(xray_digest "$temp/download")" = "$digest" ] &&
        xray_check_package_metadata "$temp/download" "$temp" "$asset" &&
        xray_package_extract_binary "$temp/download" "$temp/core" "$asset" || die 'Fresh: signed Xray package verification or extraction failed'
    chmod 700 "$temp/core" && "$temp/core" version | grep -Eq '^Xray 26[.]11[.]9 ' || return 1
    "$temp/core" run -test -config "$stage/fresh-client.json" >&2 || die 'Fresh: Xray rejected the generated JSON'
    xray_digest "$temp/core" >"$stage/fresh-core.sha256" && echo >>"$stage/fresh-core.sha256" || return 1
    [ ! -L /tmp/belt-mobile-xray ] && mkdir -p /tmp/belt-mobile-xray && belt_boot_owned /tmp/belt-mobile-xray &&
        mv "$temp/core" /tmp/belt-mobile-xray/core
)
