#!/bin/sh
# Invoked through authenticated local reverse SSH. Read all values on stdin.
set +x
set -eu
umask 077
export LC_ALL=C

IFS= read -r expected_id
IFS= read -r expected_uuid
IFS= read -r expected_ssh_uuid
IFS= read -r expected_url
IFS= read -r legacy_hash
IFS= read -r target
case "$target:$legacy_hash" in *[!0123456789abcdef:]*) exit 2 ;; esac
[ "${#target}" -eq 64 ] && [ "${#legacy_hash}" -eq 64 ] || exit 2
case "$expected_url" in https://*) ;; *) exit 2 ;; esac

config=/etc/config/owrtremote
[ "$(id -u)" -eq 0 ] && [ -f "$config" ] && [ ! -L "$config" ] || exit 3
command -v flock >/dev/null 2>&1 || exit 3
# flock is process-bound, so an SSH loss never leaves a stale lock.
exec 9>/etc/config/.owrt-belt-token.lock
flock -xn 9 || exit 3
[ -z "$(uci -q changes owrtremote)" ] || exit 3
[ "$(uci -q get owrtremote.main.router_id)" = "$expected_id" ] || exit 3
[ "$(uci -q get owrtremote.main.vless_uuid)" = "$expected_uuid" ] || exit 3
[ "$(uci -q get owrtremote.main.ssh_vless_uuid)" = "$expected_ssh_uuid" ] || exit 3
actual_url=$(uci -q get owrtremote.main.hub_url)
[ "${actual_url%/}" = "${expected_url%/}" ] || exit 3
[ "$(uci -q get owrtremote.main.enabled)" = 1 ] || exit 3
current=$(uci -q get owrtremote.main.hub_token)
if [ "$current" = "$target" ]; then
    printf '%s\n' TOKEN_STAGED
    exit 0
fi
observed=$(printf '%s' "$current" | sha256sum)
[ "${observed%% *}" = "$legacy_hash" ] || exit 4

stage=$(mktemp -d /etc/config/.owrt-token.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$stage/delta"
cp -p "$config" "$stage/original"
cp -p "$stage/original" "$stage/owrtremote"
# UCI changes are private until the final atomic rename. No restart, reload,
# or forced heartbeat is needed: the running Router Orchestrator agent rereads UCI per send.
{
    printf "set owrtremote.main.hub_token='%s'\n" "$target"
    printf 'commit owrtremote\n'
} | uci -q -c "$stage" -t "$stage/delta" batch >/dev/null
[ "$(uci -q -c "$stage" -t "$stage/delta" get owrtremote.main.hub_token)" = "$target" ] || exit 5
uci -q show owrtremote > "$stage/before"
uci -q -c "$stage" -t "$stage/delta" show owrtremote > "$stage/after"
sed '/^owrtremote\.main\.hub_token=/d' "$stage/before" | sort > "$stage/before.settings"
sed '/^owrtremote\.main\.hub_token=/d' "$stage/after" | sort > "$stage/after.settings"
cmp -s "$stage/before.settings" "$stage/after.settings" || exit 5
cmp -s "$config" "$stage/original" && [ -z "$(uci -q changes owrtremote)" ] || exit 5
mv -f "$stage/owrtremote" "$config"
sync
printf '%s\n' TOKEN_STAGED
