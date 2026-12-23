#!/bin/sh
# The router checks signed metadata through its registered HTTPS HUB.
# Installation and acceptance belong to the existing Fleet Updater.
set -eu
umask 077
root=${OWRT_PANEL_ROOT:-}
key="$root/etc/owrt-remote/belt-agent-public-key.pem"
cache="$root/tmp/owrt-remote-belt-catalog"
attempt="$cache.failed"
installed=0
build="$(cat "$root/usr/share/owrt-remote/belt-agent-build" 2>/dev/null || true)"
sequence=${build%% *}
case "$sequence" in ''|0[0-9]*|*[!0-9]*) ;; *) [ "${#sequence}" -gt 9 ] || installed=$sequence ;; esac

case "${1:-}" in
    status|check|cached) ;;
    *) printf '{"ok":false,"status":"failed","error":"Для установки используйте Fleet Updater в HUB."}\n'; exit 2 ;;
esac
reply() {
    local offer='' installed_label='Не подтверждена'
    [ "$installed" = 0 ] || installed_label="Подписанная сборка $installed"
    [ "$1" != available ] || offer=$available
    printf '{"ok":true,"status":"%s","installed_version":"%s","version":"%s","available_sequence":"%s","remote_install":true,"message":"%s"}\n' \
        "$1" "$installed_label" "$2" "$offer" "$3"
}

if [ ! -f "$key" ] || [ -L "$key" ]; then
    reply idle '' 'Не установлен доверенный ключ Router Orchestrator.'
    exit 0
fi
# The public key is provisioned out of band and its persistent file must not
# come from the network. A different key cannot advertise a release.
pin="$(openssl pkey -pubin -in "$key" -outform DER | sha256sum | awk '{print $1}')"
if [ "$pin" != @RO_TRUST_SHA256@ ]; then
    reply failed '' 'Отпечаток ключа Router Orchestrator не совпадает.'
    exit 0
fi

scratch="$(mktemp -d "$root/tmp/.belt-catalog.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
verify() {
    local file sequence tag revision
    file="$1"
    [ -s "$file" ] && [ "$(wc -c <"$file")" -le 24576 ] || return 1
    jsonfilter -i "$file" -e '@.catalog' | base64 -d >"$scratch/catalog" || return 1
    jsonfilter -i "$file" -e '@.signature' | base64 -d >"$scratch/signature" || return 1
    [ "$(wc -c <"$scratch/catalog")" -le 16384 ] &&
        [ "$(wc -c <"$scratch/signature")" -eq 64 ] &&
        openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$scratch/catalog" \
            -sigfile "$scratch/signature" >/dev/null 2>&1 || return 1
    [ "$(jsonfilter -i "$scratch/catalog" -e '@.schema')" = 1 ] &&
        [ "$(jsonfilter -i "$scratch/catalog" -e '@.channel')" = stable ] &&
        [ "$(jsonfilter -i "$scratch/catalog" -e '@.compatibility.hub_protocol')" = 1 ] &&
        [ "$(jsonfilter -i "$scratch/catalog" -e '@.compatibility.package_format')" = 1 ] || return 1
    sequence="$(jsonfilter -i "$scratch/catalog" -e '@.sequence')"
    tag="$(jsonfilter -i "$scratch/catalog" -e '@.upstream_tag')"
    revision="$(jsonfilter -i "$scratch/catalog" -e '@.revision')"
    printf '%s\n' "$sequence" | grep -Eq '^[1-9][0-9]{0,8}$' &&
        printf '%s\n' "$tag" | grep -Eq '^v[0-9]{1,9}-r[0-9]{1,9}$' &&
        printf '%s\n' "$revision" | grep -Eq '^[a-f0-9]{40}$' || return 1
    available=$sequence
    available_tag=$tag
    catalog_hash="$(sha256sum "$scratch/catalog" | awk '{print $1}')"
}

cached=0
old_hash=''
if [ -f "$cache" ] && [ ! -L "$cache" ] && verify "$cache"; then
    cached=$available
    old_hash=$catalog_hash
fi
if [ "$1" = check ]; then
    : >"$scratch/failed" && mv -f "$scratch/failed" "$attempt"
    hub="$(uci -q get owrtremote.main.hub_url || true)"
    case "$hub" in
        https://*)
            if curl -q --proto '=https' --fail --silent --connect-timeout 4 --max-time 8 \
                --max-filesize 24576 -o "$scratch/envelope" "${hub%/}/api/belt-release/catalog" &&
                verify "$scratch/envelope" &&
                { [ "$available" -gt "$cached" ] || { [ "$available" = "$cached" ] && [ "$catalog_hash" = "$old_hash" ]; }; }; then
                mv -f "$scratch/envelope" "$cache" && rm -f "$attempt"
            fi ;;
    esac
fi
compatible() {
    local release abi
    release="$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" "$root/etc/openwrt_release" 2>/dev/null || true)"
    abi="$(sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" "$root/etc/openwrt_release" 2>/dev/null || true)"
    case "$abi" in aarch64_cortex-a53|mipsel_24kc) ;; *) return 1 ;; esac
    case "$release" in 23.05.*|24.10.*) ;; *) return 1 ;; esac
    jsonfilter -i "$scratch/catalog" -e '@.compatibility.openwrt[*]' | grep -Fxq "${release%.*}"
}

if [ -f "$attempt" ]; then
    reply failed '' 'Не удалось проверить актуальный каталог HUB.'
elif [ ! -e "$cache" ] && [ ! -L "$cache" ]; then
    reply idle '' 'Каталог ещё не проверен. Для проверки выполните ro update.'
elif [ -L "$cache" ] || ! verify "$cache"; then
    reply failed '' 'Локальная копия каталога не прошла проверку подписи или формата.'
elif [ "$available" -gt "$installed" ]; then
    if compatible; then
        reply available "$available ($available_tag)" 'Доступна подписанная сборка. Для установки используйте Fleet Updater в HUB.'
    else
        reply idle '' 'Проверенный каталог не подтверждает совместимость этой платформы.'
    fi
elif [ "$available" -eq "$installed" ]; then
    reply current "Router Orchestrator $available ($available_tag)" 'Установлена последняя версия.'
else
    reply local_newer '' 'Установленная сборка новее доставленного каталога Router Orchestrator.'
fi
