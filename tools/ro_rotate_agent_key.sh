#!/bin/sh
# Run through authenticated local SSH in an operator-approved maintenance window.
set -eu
umask 077
action="${1:-}" proof="${2:?rotation proof required}" next="${3:?new public key required}"
installation="${4:?expected installation ID required}"
dir=/etc/owrt-remote
key="$dir/belt-agent-public-key.pem"
floor="$dir/belt-release-sequence"
die() { echo "$1" >&2; exit 1; }
fingerprint() {
    openssl pkey -pubin -in "$1" -outform DER -out "$temp/der" || return 1
    sha256sum "$temp/der" | cut -d' ' -f1
}
[ "$(id -u)" = 0 ] || die 'root required'
[ -d "$dir" ] && [ ! -L "$dir" ] && [ -f "$key" ] && [ ! -L "$key" ] || die 'missing installed trust'
[ -f "$floor" ] && [ ! -L "$floor" ] || die 'missing installed sequence'
exec 8</root
flock -xn 8 || die 'key rotation already running'
[ ! -e "$dir/belt-pending-stage" ] && [ ! -d /tmp/owrt-remote-panel-update/lock ] &&
    [ ! -d /tmp/owrt-remote-control/worker-lock ] || die 'complete the current transaction first'
work=/tmp/owrt-remote-panel-update
[ ! -L "$work" ] || die 'invalid update directory'
mkdir -p "$work"
mkdir "$work/lock" || die 'installer already running'
trap 'rmdir "$work/lock"' EXIT
temp="$(mktemp -d "$dir/.rotation.XXXXXX")" || exit 1
trap 'rm -rf "$temp"; rmdir "$work/lock"' EXIT
cp "$proof" "$temp/proof"
cp "$next" "$temp/next"
field() { jsonfilter -i "$temp/proof" -e "$1"; }
old="$(field '@.transition.old')" new="$(field '@.transition.new')" since="$(field '@.transition.since')"
id="$(field '@.transition.installation')"
printf '%s\n' "$old" "$new" | awk 'length!=64 || /[^0-9a-f]/{exit 1}' || die 'invalid key identity'
[ "$old" != "$new" ] && [ "$id" = "$installation" ] && [ "${#id}" = 32 ] || die 'wrong installation'
case "$id" in *[!0-9a-f]*) die 'invalid installation' ;; esac
case "$since" in ''|*[!0-9]*|0*) die 'invalid sequence' ;; esac
read -r seen revision < "$floor"
case "$seen" in ''|*[!0-9]*|0*) die 'invalid local sequence' ;; esac
[ "${#since}" -le 9 ] && [ "${#seen}" -le 9 ] && [ "$since" -eq "$((seen+1))" ] || die 'sequence changed'
[ "$(fingerprint "$temp/next")" = "$new" ] || die 'new key mismatch'
previous="$dir/ro-key-before-$since.pem"
active="$(fingerprint "$key")"
case "$active" in
    "$old") original="$key" ;;
    "$new") original="$previous" ;;
    *) die 'old trust mismatch' ;;
esac
[ -f "$original" ] && [ ! -L "$original" ] && [ "$(fingerprint "$original")" = "$old" ] || die 'old key missing'
printf '{"installation":"%s","new":"%s","old":"%s","since":%s}\n' "$id" "$new" "$old" "$since" >"$temp/transition"
for side in old new; do
    field "@.${side}_signature" >"$temp/encoded"
    openssl base64 -A -d -in "$temp/encoded" -out "$temp/signature"
    public="$original"; [ "$side" = old ] || public="$temp/next"
    openssl pkeyutl -verify -pubin -inkey "$public" -rawin -in "$temp/transition" -sigfile "$temp/signature" >/dev/null ||
        die 'key rotation signature mismatch'
done
case "$action" in
    check) ;;
    apply)
        if [ "$active" = "$old" ]; then
            cp "$key" "$temp/previous"
            mv "$temp/previous" "$previous"
            sync
            mv "$temp/next" "$key"
            sync
        fi ;;
    undo)
        if [ "$active" = "$new" ]; then
            cp "$original" "$temp/restore"
            mv "$temp/restore" "$key"
            sync
        fi ;;
    *) die 'expected check, apply or undo' ;;
esac
echo 'Rotation proof verified'
