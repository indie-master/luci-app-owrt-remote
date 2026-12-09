# Read local metadata and the last confirmed observations. No probes or changes.
client_overview() {
	local metadata release build reason
	metadata=/usr/share/owrt-remote/product-versions.json
	product_version="$(jsonfilter -i "$metadata" -e '@.product_version' 2>/dev/null)"
	agent_version="$(jsonfilter -i "$metadata" -e '@.agent_version' 2>/dev/null)"
	release="$(cat /usr/share/owrt-remote/panel-version 2>/dev/null)"
	upstream_version=''
	if printf '%s\n' "$release" | awk 'NR==1 && /^[0-9]+ [0-9]+$/ && length<=19 {ok=1} END{exit !(NR==1 && ok)}'; then
		upstream_version="v${release%% *}-r${release##* }"
	fi
	build="$(cat /usr/share/owrt-remote/belt-agent-build 2>/dev/null)"
	build_sequence=''
	if printf '%s\n' "$build" | awk 'NR==1 && /^[1-9][0-9]* [a-f0-9]+$/ && length($1)<=9 && length($2)==40 {ok=1} END{exit !(NR==1 && ok)}'; then
		build_sequence="${build%% *}"
	fi
	agent_state=unknown
	if [ -x /etc/init.d/owrt-remote ]; then
		agent_state=stopped
		/etc/init.d/owrt-remote running >/dev/null 2>&1 && agent_state=running
	fi
	xray_state="$("$AGENT" xray-status 2>/dev/null)"
	case "$xray_state" in running|stopped) ;; *) xray_state=unknown ;; esac
	xray_version="$("$AGENT" xray-version 2>/dev/null | sed -n '1s/^Xray \([0-9][a-zA-Z0-9.+-]*\).*/\1/p')"
	hub_state=unconfigured
	if [ -n "$(uci_get hub_url '')" ]; then
		hub_state=unknown
		reason="$(head -c 1024 /tmp/owrt-remote-heartbeat-last 2>/dev/null |
			sed -n '1s/^[^;]*; attempt=[0-9/]*; rc=[0-9]*; reason=\([a-z_]*\); .*/\1/p')"
		case "$reason" in
			ok) hub_state=acknowledged ;;
			auth_rejected) hub_state=authorization ;;
			dns_failed|connect_failed|timeout|connection_interrupted) hub_state=network ;;
			tls_handshake_failed|tls_verification_failed) hub_state=tls ;;
			?*) hub_state=failed ;;
		esac
	fi
}

client_overview_json() {
	client_overview
	# These fields are fixed enums or bounded version strings. Never echo UCI,
	# paths, diagnostics, or credentials into the status response.
	local value offer='' update_status=idle result
	if [ -s /tmp/owrt-remote-belt-catalog ] || [ -e /tmp/owrt-remote-belt-catalog.failed ]; then
		result="$(sh "$PANEL_UPDATER" cached 2>/dev/null)"
		offer="$(printf '%s' "$result" | jsonfilter -e '@.available_sequence' 2>/dev/null)"
		update_status="$(printf '%s' "$result" | jsonfilter -e '@.status' 2>/dev/null)"
		case "$update_status" in current|available|idle|failed|local_newer) ;; *) update_status=failed ;; esac
	fi
	for value in "$product_version" "$agent_version" "$xray_version" "$offer"; do
		case "$value" in *[!0-9A-Za-z.+-]*) http_json; printf '{"ok":false}\n'; return ;; esac
		[ "${#value}" -le 41 ] || { http_json; printf '{"ok":false}\n'; return; }
	done
	http_json
	printf '{"ok":true,"product":"%s","agent_version":"%s","upstream":"%s","sequence":"%s","xray_version":"%s","agent":"%s","xray":"%s","hub":"%s","update_status":"%s","available_sequence":"%s"}\n' \
		"$product_version" "$agent_version" "$upstream_version" "$build_sequence" "$xray_version" "$agent_state" "$xray_state" "$hub_state" "$update_status" "$offer"
}
