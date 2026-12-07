# Used by the signed Router Orchestrator variant of the v126 agent.
belt_stream_settings() {
    belt_network=tcp
    transport_security="$(uci_get transport_security tls)"
    transport_tls=''
    case "$(uci_get vps_transport ''):$transport_security" in
        ws:tls)
            local sni path
            sni="$(uci_get tls_server_name "$(uci_get vps_sni '')")"
            path="$(uci_get vps_ws_path /owrt-ws/)"
            case "$sni" in ''|*[!A-Za-z0-9._-]*) return 1 ;; esac
            case "$path" in /*) ;; *) return 1 ;; esac
            case "$path" in *[!A-Za-z0-9/._~-]*) return 1 ;; esac
            belt_network=ws
            transport_tls=", \"tlsSettings\": {\"serverName\": \"$sni\", \"allowInsecure\": false, \"alpn\": [\"http/1.1\"]}, \"wsSettings\": {\"host\": \"$sni\", \"path\": \"$path\"}"
            ;;
        tcp:none|tcp:tls)
            if [ "$transport_security" = none ] || belt_tcp_enrolled; then
                belt_tcp_enrolled || return 1
                transport_security=none
            else
                belt_native_tls
            fi ;;
        :tls) belt_native_tls ;;
        *) return 1 ;;
    esac
}

belt_native_tls() {
    transport_tls=", \"tlsSettings\": {\"serverName\": \"$(json_escape "$(uci_get tls_server_name "$vps_host")")\", \"allowInsecure\": false, \"minVersion\": \"1.2\"}"
}

belt_tcp_enrolled() {
    local expected
    expected="$(cat /etc/owrt-remote/belt-legacy-tcp.sha256 2>/dev/null)" || return 1
    [ "$expected" = "$(belt_tcp_fingerprint)" ]
}

belt_tcp_fingerprint() {
    printf '%s\n' "$(uci_get vps_host '')" "$(uci_get vps_port '')" \
        "$(uci_get vless_uuid '')" "$(uci_get ssh_vless_uuid '')" |
        sha256sum | awk '{print $1}'
}

belt_profile_value() {
    jsonfilter -i "$1" -e "@.outbounds[@.tag=\"$2\"].$3" 2>/dev/null
}

belt_applied_profile() (
    local config stamp pid hash binary field value other
    config="$(uci_get xray_config /etc/xray/owrt-remote-client.json)"
    stamp="$(xray_runtime_dir)/belt-applied"
    read -r pid hash <"$stamp" 2>/dev/null || return 1
    binary="$(xray_bin_path)"
    [ "$(readlink -f "/proc/$pid/exe")" = "$(readlink -f "$binary")" ] || return 1
    tr '\000' '\n' <"/proc/$pid/cmdline" | grep -Fxq "$config" || return 1
    [ "$(sha256sum "$config" | awk '{print $1}')" = "$hash" ] || return 1
    for field in network security tlsSettings.serverName wsSettings.path; do
        value="$(belt_profile_value "$config" vps-interconn "streamSettings.$field")"
        other="$(belt_profile_value "$config" vps-ssh-interconn "streamSettings.$field")"
        [ "$value" = "$other" ] || return 1
        case "$field" in
            network) network=$value ;;
            security) security=$value ;;
            tlsSettings.serverName) sni=$value ;;
            wsSettings.path) path=$value ;;
        esac
    done
    case "$network:$security" in tcp:none|tcp:tls|ws:tls) ;; *) return 1 ;; esac
    printf '{"network":%s,"security":%s,"sni":%s,"ws_path":%s,"sha256":%s}' \
        "$(json_string "$network")" "$(json_string "$security")" "$(json_string "$sni")" \
        "$(json_string "$path")" "$(json_string "$hash")"
)
