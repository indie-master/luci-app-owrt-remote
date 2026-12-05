#!/bin/sh
# Verified by the Owner-issued command with OpenWrt usign and the exact digest.
set -eu
set +x
umask 077
die() { printf '%s\n' "$*" >&2; exit 1; }
SEQ=@SEQUENCE@
REV=@REVISION@
hub=$1
case "$hub" in https://*) ;; *) die 'Требуется HTTPS HUB' ;; esac
case "${hub#https://}" in ''|*[!A-Za-z0-9.:-]*) die 'Недопустимый адрес HUB' ;; esac
root=/root/.belt-mobile
stage=$root/bundle
[ "$(id -u)" = 0 ] || die 'Требуется root'
[ ! -L "$root" ] && [ ! -L "$stage" ] || die 'Небезопасный путь установки'
mkdir -p "$root"
chmod 700 "$root"
if [ -f "$root/result" ]; then cat "$root/result"; fi
release="$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" /etc/openwrt_release)"
abi="$(sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" /etc/openwrt_release)"
case "$release" in 23.05.*|24.10.*) ;; *) die 'Эта версия OpenWrt не проверена' ;; esac
case "$abi" in aarch64_cortex-a53|mipsel_24kc) ;; *) die 'Этот ABI ещё не проверен для мобильного пилота' ;; esac
awk '/^MemAvailable:/ && $2>=16384 {ok=1} END{exit !ok}' /proc/meminfo || die 'Требуется 16 МиБ свободной RAM'
df -Pk /root | awk 'END{exit !($4>=8192)}' || die 'Требуется 8 МиБ свободной Flash для комплекта и резервной копии'
if [ -f /etc/config/owrtremote ] && [ -x /usr/sbin/owrt-remote ] && [ -x /etc/init.d/owrt-remote ]; then
    mode=migration
elif [ ! -e /etc/config/owrtremote ] && [ ! -e /usr/sbin/owrt-remote ] && [ ! -e /etc/init.d/owrt-remote ]; then
    mode=fresh
else
    die 'Обнаружена неполная установка. Сохраните имеющиеся файлы и проверьте локальное восстановление.'
fi
printf 'OpenWrt %s · %s · %s\n' "$release" "$abi" "$mode"
exec 8>"$root/prepare.lock"
# opkg serializes package transactions. Hold a process-bound lock through
# installation once the OpenWrt flock utility is available.
deps=''
for pair in openssl:openssl-util curl:curl flock:flock setsid:setsid jsonfilter:jsonfilter; do
    command -v "${pair%:*}" >/dev/null || deps="$deps ${pair#*:}"
done
if [ -n "$deps" ]; then
    command -v opkg >/dev/null && grep -Eq '^option[[:space:]]+check_signature([[:space:]]+(1|true))?[[:space:]]*$' /etc/opkg.conf ||
        die 'Требуется штатный opkg с проверкой подписей'
    printf 'Установить отсутствующие пакеты из подписанных репозиториев OpenWrt?%s [y/N] ' "$deps" >/dev/tty
    read -r answer </dev/tty
    [ "$answer" = y ] || die 'Отменено'
    for conf in /etc/opkg.conf /etc/opkg/*.conf; do
        [ ! -f "$conf" ] || awk '$1=="src" || $1=="src/gz" {
            if ($3 !~ /^https:\/\/downloads[.]openwrt[.]org\//) exit 1
        }' "$conf" || die 'Требуется проверка настроенных репозиториев opkg'
    done
    opkg update && opkg --noaction install $deps >"$root/package-plan" 2>&1 || die 'Подготовка пакетов не удалась'
    cat "$root/package-plan"
    if grep -Ei 'upgrading|downgrading|removing|reinstalling' "$root/package-plan"; then die 'План меняет установленные пакеты'; fi
    opkg install $deps || die 'Установка пакетов не удалась'
fi
flock -xn 8 || die 'Установка уже выполняется. Статус: cat /root/.belt-mobile/result'
if [ -s /etc/owrt-remote/belt-pending-stage ] || [ -d /tmp/owrt-remote-panel-update/lock ] ||
    [ -d /tmp/owrt-remote-control/worker-lock ] || [ -d /tmp/owrt-remote-control/dispatch-lock ]; then
    die 'Выполняется штатная транзакция или требуется её восстановление'
fi
request() {
    curl -q --proto '=https' --fail --silent --show-error --connect-timeout 5 --max-time 15 \
        --max-filesize 32768 -H 'Content-Type: application/json' --data-binary @"$2" -o "$3" "$hub/api/belt-mobile/$1"
}
get() {
    curl -q --proto '=https' --silent --fail --show-error --connect-timeout 6 --max-time 90 --max-filesize "$3" \
        -o "$2" "$hub/api/belt-mobile/$REV/$1"
}
tmp="$(mktemp -d /tmp/belt-mobile.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP TERM INT
get key "$tmp/key" 256
openssl pkey -pubin -in "$tmp/key" -outform DER -out "$tmp/der"
echo '07ae393c94175269659562909b80c4a942ea29e207c948f6e15eeb8458bec506  der' | (cd "$tmp" && sha256sum -c -) || die 'Недоверенный ключ Belt'
curl -q --proto '=https' --silent --fail --connect-timeout 5 --max-time 12 --max-filesize 24576 \
    -o "$tmp/proof" "$hub/api/belt-release/catalog"
jsonfilter -i "$tmp/proof" -e '@.catalog' | openssl base64 -d -A >"$tmp/catalog"
jsonfilter -i "$tmp/proof" -e '@.signature' | openssl base64 -d -A >"$tmp/signature"
openssl pkeyutl -verify -pubin -inkey "$tmp/key" -rawin -in "$tmp/catalog" -sigfile "$tmp/signature" >/dev/null ||
    die 'Ошибка подписи каталога'
[ "$(jsonfilter -i "$tmp/catalog" -e '@.schema')" = 1 ] &&
    [ "$(jsonfilter -i "$tmp/catalog" -e '@.channel')" = stable ] &&
    [ "$(jsonfilter -i "$tmp/catalog" -e '@.compatibility.package_format')" = 1 ] &&
    [ "$(jsonfilter -i "$tmp/catalog" -e '@.sequence')" = "$SEQ" ] &&
    [ "$(jsonfilter -i "$tmp/catalog" -e '@.revision')" = "$REV" ] || die 'Каталог изменился, получите новую команду'
if [ -f /etc/owrt-remote/belt-release-sequence ]; then
    read -r seen old </etc/owrt-remote/belt-release-sequence
    case "$seen" in ''|*[!0-9]*) die 'Повреждён счётчик релизов' ;; esac
    [ "$seen" -le "$SEQ" ] || die 'Откат последовательности запрещён'
fi
get bundle "$tmp/bundle.tgz" 2097152
digest="$(jsonfilter -i "$tmp/catalog" -e '@.assets["belt-agent.tar.gz"].sha256')"
[ "$(sha256sum "$tmp/bundle.tgz" | cut -d' ' -f1)" = "$digest" ] || die 'Ошибка SHA256 комплекта'
# The exact archive inventory is verified and expansion bounded by the serving
# HUB. Independently reject links, traversal and duplicate members on the router.
tar -tzf "$tmp/bundle.tgz" >"$tmp/names"
awk '/[^A-Za-z0-9_.\/-]|^\/|(^|\/)\.\.?($|\/)|\/\/|\/$/ || seen[$0]++ {exit 1} END {if(NR>128) exit 1}' "$tmp/names" ||
    die 'Недопустимый инвентарь файлов'
tar -tvzf "$tmp/bundle.tgz" | awk 'substr($0,1,1)!="-" {exit 1}' || die 'В комплекте есть ссылки'
if [ ! -e "$stage" ]; then
    scratch="$(mktemp -d "$root/.extract.XXXXXX")"
    tar -xzf "$tmp/bundle.tgz" -C "$scratch" && mv "$scratch" "$stage" || die 'Ошибка распаковки'
fi
# Check the actual stage against the signed archive on every resume. Never
# trust an old, separately signed inventory with a newer catalog.
(cd "$stage" &&
    tar -xzOf "$tmp/bundle.tgz" local.manifest >"$tmp/outer" && cmp -s local.manifest "$tmp/outer" &&
    openssl pkeyutl -verify -pubin -inkey "$tmp/key" -rawin -in local.manifest -sigfile local.manifest.sig >/dev/null &&
    tail -n +2 local.manifest | sha256sum -c - >/dev/null &&
    openssl pkeyutl -verify -pubin -inkey "$tmp/key" -rawin -in router-update.manifest -sigfile router-update.manifest.sig >/dev/null &&
    tail -n +4 router-update.manifest | awk '{print $1 "  files/" $3}' | sha256sum -c - >/dev/null) || die 'Ошибка подписанного инвентаря'
trust=/etc/owrt-remote/belt-agent-public-key.pem
if [ -e "$trust" ]; then
    [ ! -L "$trust" ] && cmp -s "$tmp/key" "$trust" || die 'На устройстве сохранён другой ключ'
fi
if [ -f /usr/share/owrt-remote/belt-agent-build ] &&
    [ "$(cat /usr/share/owrt-remote/belt-agent-build)" = "$SEQ $REV" ]; then
    sh /usr/sbin/owrt-remote belt-boot-check || die 'Проверьте загрузочную копию работающей сборки'
    if [ -f "$root/complete" ]; then cat "$root/result"; exit 0; fi
    if [ -s "$root/request" ] && [ -f "/etc/owrt-remote/belt-fork-$SEQ-backup/complete" ]; then
        [ "$(cat "$root/hub")" = "$hub" ] || die 'Адрес HUB изменился'
        setsid sh "$stage/mobile-worker.sh" finish </dev/null >"$root/worker.log" 2>&1 8>&8 &
        echo 'Возобновлена проверка установленной сборки. Статус: cat /root/.belt-mobile/result'
        exit 0
    fi
fi
printf '%s\n' "$hub" >"$root/hub"
if [ ! -s "$root/session" ]; then
    openssl rand -hex 32 >"$root/session.new" && mv "$root/session.new" "$root/session"
fi
session="$(cat "$root/session")"
common="\"build\":\"$SEQ $REV\",\"session\":\"$session\""
printf '{%s}' "$common" >"$root/request"
if ! request resume "$root/request" "$tmp/offer" 2>/dev/null; then
    printf 'Введите одноразовый код Owner: ' >/dev/tty
    # OpenWrt /bin/sh is BusyBox ash. Its silent read restores terminal
    # flags itself, including on interruption, without a coreutils-stty package.
    IFS= read -rs code </dev/tty || code=''
    printf '\n' >/dev/tty
    case "$code" in *[!0-9a-f]*|'') die 'Неверный формат кода' ;; esac
    [ "${#code}" = 64 ] || die 'Неверная длина кода'
    extra=''
    if [ "$mode" = migration ]; then
        for key in router_id vless_uuid ssh_vless_uuid hub_token; do
            value="$(uci -q get "owrtremote.main.$key")"
            case "$value" in ''|*[!A-Za-z0-9._~-]*) die 'Не удалось проверить историческую идентичность' ;; esac
            case "$key" in router_id) field=id ;; vless_uuid) field=luci ;; ssh_vless_uuid) field=ssh ;; hub_token) field=token ;; esac
            extra="$extra,\"$field\":\"$value\""
        done
        [ "$(uci -q get owrtremote.main.hub_url | sed 's@/$@@')" = "$hub" ] || die 'Адрес существующего HUB отличается'
    fi
    printf '{%s,"code":"%s","mode":"%s"%s}' "$common" "$code" "$mode" "$extra" >"$tmp/claim"
    request claim "$tmp/claim" "$tmp/offer" || die 'HUB не подтвердил карточку, приглашение или действующий профиль Xray'
fi
[ "$(jsonfilter -i "$tmp/offer" -e '@.mode')" = "$mode" ] || die 'Неверный режим'
cp "$tmp/key" "$stage/mobile.key"
mv "$tmp/offer" "$root/offer.new" && mv "$root/offer.new" "$root/offer"
if [ "$mode" = migration ]; then
    if [ ! -e "$trust" ]; then
        mkdir -p /etc/owrt-remote
        cp "$tmp/key" "$trust.new" && chmod 644 "$trust.new" && mv "$trust.new" "$trust"
    fi
    # Bind any pre-existing TCP exception to this exact historical profile.
    if [ "$(uci -q get owrtremote.main.vps_transport || echo tcp)" = tcp ] &&
        [ "$(jsonfilter -i "$root/offer" -e '@.config.transport_security')" = none ]; then
        printf 'Разрешить текущий TCP без TLS только для существующей пары UUID и адреса? [y/N] ' >/dev/tty
        read -r answer </dev/tty
        [ "$answer" = y ] || die 'TCP не разрешён'
        (for key in vps_host vps_port vless_uuid ssh_vless_uuid; do uci -q get "owrtremote.main.$key"; done) |
            sha256sum | cut -d' ' -f1 > "$root/tcp"
        target=/etc/owrt-remote/belt-legacy-tcp.sha256
        if [ -e "$target" ]; then cmp -s "$root/tcp" "$target" || die 'Действующее разрешение TCP отличается'
        else cp "$root/tcp" "$target.new" && mv "$target.new" "$target"; fi
    fi
    token="$(uci -q get owrtremote.main.hub_token)"
    { for key in id vless_uuid ssh_vless_uuid hub_url; do jsonfilter -i "$root/offer" -e "@.config.$key"; done
      printf '%s' "$token" | sha256sum | cut -d' ' -f1
      jsonfilter -i "$root/offer" -e '@.config.hub_token'
    } | sh "$stage/token.sh" || die 'Не удалось безопасно перевести токен'
    /usr/sbin/owrt-remote heartbeat >/dev/null || die 'Старый агент не подтвердил индивидуальный heartbeat'
fi
printf '%s\n' "$mode" >"$root/mode"
sync
printf '%s\n' 'Проверка и пробная установка. Статус: cat /root/.belt-mobile/result' >"$root/result"
setsid sh "$stage/mobile-worker.sh" </dev/null >"$root/worker.log" 2>&1 8>&8 &
cat "$root/result"
