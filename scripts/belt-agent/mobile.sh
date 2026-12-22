#!/bin/sh
# Verified by the Owner-issued command with OpenWrt usign and the exact digest.
set -eu
set +x
umask 077
die() { printf '%s\n' "$*" >&2; exit 1; }
# RO_PROGRESS
SEQ=@SEQUENCE@
REV=@REVISION@
hub=$1
case "$hub" in https://*) ;; *) die 'Требуется HTTPS HUB' ;; esac
case "${hub#https://}" in ''|*[!A-Za-z0-9.:-]*) die 'Недопустимый адрес HUB' ;; esac
root=/root/.belt-mobile
stage=$root/bundle
[ "$(id -u)" = 0 ] || die 'Требуется root'
[ ! -L "$root" ] && [ ! -L "$stage" ] || die 'Небезопасный путь установки'
requested=${2:-auto}
ticket=${3:-}
case "$ticket" in *[!0-9a-f]*) die 'Некорректный номер приглашения' ;; esac
[ -z "$ticket" ] || [ "${#ticket}" = 16 ] || die 'Некорректный номер приглашения'
resume_ticket="$(cat "$root/ticket" 2>/dev/null || true)"
tmp="$(mktemp -d /tmp/belt-mobile.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP TERM INT
release="$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" /etc/openwrt_release)"
abi="$(sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" /etc/openwrt_release)"
case "$release" in 23.05.*|24.10.*) ;; *) die 'Эта версия OpenWrt не проверена' ;; esac
case "$abi" in aarch64_cortex-a53|mipsel_24kc) ;; *) die 'Этот ABI ещё не проверен для мобильного пилота' ;; esac
awk '/^MemAvailable:/ && $2>=16384 {ok=1} END{exit !ok}' /proc/meminfo || die 'Требуется 16 МиБ свободной RAM'
df -Pk /root | awk 'END{exit !($4>=8192)}' || die 'Требуется 8 МиБ свободной Flash для комплекта и резервной копии'
pending=/etc/owrt-remote/belt-pending-stage
if [ -e "$pending" ]; then
    [ ! -L "$pending" ] && [ "$(cat "$pending")" = "$stage" ] || die 'Завершите ранее начатую транзакцию Fleet через штатное восстановление'
    mode="$(cat "$root/mode")"
    case "$mode" in recovery|fresh|migration) ;; *) die 'Повреждён режим прерванной установки' ;; esac
elif [ "$requested" = recovery ]; then
    [ -s /etc/config/owrtremote ] && [ ! -L /etc/config/owrtremote ] || die 'Recovery требует сохранённую UCI'
    mode=recovery
elif [ -f /etc/config/owrtremote ] && [ -x /usr/sbin/owrt-remote ] && [ -x /etc/init.d/owrt-remote ]; then
    mode=migration
elif [ ! -e /etc/config/owrtremote ] && [ ! -e /usr/sbin/owrt-remote ] && [ ! -e /etc/init.d/owrt-remote ]; then
    mode=fresh
else
    die 'Неполная установка. Выберите восстановление существующей карточки в HUB.'
fi
# A completed Fresh installation now has a full agent. Its original command
# may resume finish; a Fresh invitation never overwrites an existing device.
if [ ! -e "$pending" ] && [ "$mode" != fresh ] && [ -e /etc/owrt-remote/control/stopped ]; then
    die 'Xray остановлен оператором'
fi
installed="$(cat /usr/share/owrt-remote/belt-agent-build 2>/dev/null || true)"
if [ "$requested" != auto ] && [ "$mode" != "$requested" ]; then
    [ "$installed" = "$SEQ $REV" ] && [ "$requested" = fresh ] && [ "$(cat "$root/mode" 2>/dev/null)" = fresh ] ||
        die 'Режим приглашения отличается от состояния устройства'
fi
printf 'OpenWrt %s · %s · %s\n' "$release" "$abi" "$mode"
deps=''
for pair in openssl:openssl-util curl:curl flock:flock setsid:setsid jsonfilter:jsonfilter; do
    command -v "${pair%:*}" >/dev/null || deps="$deps ${pair#*:}"
done
if [ -n "$deps" ]; then
    [ "$mode" != recovery ] || die "Для проверки личности в Recovery необходимы команды из пакетов:$deps"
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
    opkg update && opkg --noaction install $deps >"$tmp/package-plan" 2>&1 || die 'Подготовка пакетов не удалась'
    cat "$tmp/package-plan"
    if grep -Ei 'upgrading|downgrading|removing|reinstalling' "$tmp/package-plan"; then die 'План меняет установленные пакеты'; fi
    opkg install $deps || die 'Установка пакетов не удалась'
fi
# Lock a stable root-owned directory, without changing device state before claim.
exec 8</root
flock -xn 8 || die 'Установка уже выполняется. Статус: cat /root/.belt-mobile/result'
old_lock=0
if [ -e "$root/prepare.lock" ] || [ -L "$root/prepare.lock" ]; then
    [ -f "$root/prepare.lock" ] && [ ! -L "$root/prepare.lock" ] || die 'Неверный тип блокировки Router Orchestrator'
    exec 9<"$root/prepare.lock"
    flock -xn 9 || die 'Предыдущий мобильный установщик ещё работает'
    old_lock=1
fi
if [ -d /tmp/owrt-remote-panel-update/lock ] || [ -d /tmp/owrt-remote-control/worker-lock ] ||
    [ -d /tmp/owrt-remote-control/dispatch-lock ]; then die 'Выполняется штатная транзакция'; fi
request() {
    curl -q --proto '=https' --fail --silent --show-error --connect-timeout 5 --max-time 15 \
        --max-filesize 32768 -H 'Content-Type: application/json' --data-binary @"$2" -o "$3" "$hub/api/belt-mobile/$1"
}
get() {
    curl -q --proto '=https' --silent --fail --show-error --connect-timeout 6 --max-time 90 --max-filesize "$3" \
        -o "$2" "$hub/api/belt-mobile/$REV/$1"
}
get key "$tmp/key" 256
openssl pkey -pubin -in "$tmp/key" -outform DER -out "$tmp/der"
echo '@RO_TRUST_SHA256@  der' | (cd "$tmp" && sha256sum -c -) || die 'Недоверенный ключ Router Orchestrator'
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
mkdir "$tmp/verified"
tar -xzf "$tmp/bundle.tgz" -C "$tmp/verified" || die 'Ошибка распаковки'
# Check the actual stage against the signed archive on every resume. Never
# trust an old, separately signed inventory with a newer catalog.
(cd "$tmp/verified" &&
    tar -xzOf "$tmp/bundle.tgz" local.manifest >"$tmp/outer" && cmp -s local.manifest "$tmp/outer" &&
    openssl pkeyutl -verify -pubin -inkey "$tmp/key" -rawin -in local.manifest -sigfile local.manifest.sig >/dev/null &&
    tail -n +2 local.manifest | sha256sum -c - >/dev/null &&
    openssl pkeyutl -verify -pubin -inkey "$tmp/key" -rawin -in router-update.manifest -sigfile router-update.manifest.sig >/dev/null &&
    tail -n +4 router-update.manifest | awk '{print $1 "  files/" $3}' | sha256sum -c - >/dev/null) || die 'Ошибка подписанного инвентаря'
if [ "${seen:-0}" = "$SEQ" ]; then
    [ "$old" = "$(sha256sum "$tmp/verified/router-update.manifest" | cut -d' ' -f1)" ] || die 'Повторное использование sequence с другим инвентарём'
fi
trust=/etc/owrt-remote/belt-agent-public-key.pem
if [ -e "$trust" ]; then
    [ ! -L "$trust" ] && cmp -s "$tmp/key" "$trust" || die 'На устройстве сохранён другой ключ'
fi
if [ -s /etc/owrt-remote/belt-pending-stage ]; then
    # The previously armed transaction authenticates its own inventory.
    ( . "$tmp/verified/recovery.sh"; start ) || die 'Не удалось восстановить прерванную транзакцию'
    [ ! -e "$pending" ] || die 'Требуется локальная проверка незавершённой операции'
    if [ "$old_lock" = 1 ]; then flock -u 9; fi
    flock -u 8
    sh "$tmp/verified/mobile.sh" "$hub" "$requested" "$ticket"
    exit $?
fi
same=0
if [ -d "$stage" ] && cmp -s "$stage/local.manifest" "$tmp/outer" &&
    (cd "$stage" && tail -n +2 local.manifest | sha256sum -c - >/dev/null &&
        tail -n +4 router-update.manifest | awk '{print $1 "  files/" $3}' | sha256sum -c - >/dev/null); then same=1; fi
if [ "$same" = 1 ] && [ "$ticket" = "$resume_ticket" ] && [ "$installed" = "$SEQ $REV" ] &&
    sh "$tmp/verified/files/usr/sbin/owrt-remote" belt-boot-check &&
    sh "$stage/install.sh" status "$stage" | grep -Fxq V126_ROUTER_STATUS=installed; then
    if [ -f "$root/complete" ]; then cat "$root/result"; exit 0; fi
    if [ -s "$root/request" ] && [ -f "/etc/owrt-remote/belt-fork-$SEQ-backup/complete" ]; then
        [ "$(cat "$root/hub")" = "$hub" ] || die 'Адрес HUB изменился'
        printf '%s\n' 'Возобновлена проверка установленной сборки' >"$root/result"
        ro_session_exec "$stage/mobile-worker.sh" finish </dev/null >"$root/worker.log" 2>&1 8>&8 9>&9 &
        ro_follow_install "$!"
        exit 0
    fi
fi
if [ "$same" = 1 ] && [ "$ticket" = "$resume_ticket" ] && [ -s "$root/session" ]; then cp "$root/session" "$tmp/session"
else openssl rand -hex 32 >"$tmp/session"; fi
session="$(cat "$tmp/session")"
common="\"build\":\"$SEQ $REV\",\"session\":\"$session\""
printf '{%s}' "$common" >"$tmp/request"
if ! request resume "$tmp/request" "$tmp/offer" 2>/dev/null; then
    printf 'Введите одноразовый код Owner: ' >/dev/tty
    # OpenWrt /bin/sh is BusyBox ash. Its silent read restores terminal
    # flags itself, including on interruption, without a coreutils-stty package.
    IFS= read -rs code </dev/tty || code=''
    printf '\n' >/dev/tty
    case "$code" in *[!0-9a-f]*|'') die 'Неверный формат кода' ;; esac
    [ "${#code}" = 64 ] || die 'Неверная длина кода'
    if [ -n "$ticket" ]; then
        [ "$(printf '%s' "$code" | sha256sum | cut -c1-16)" = "$ticket" ] || die 'Код другого приглашения'
    fi
    # Always rotate the session on a new claim, including reissue after revoke.
    openssl rand -hex 32 >"$tmp/session"
    session="$(cat "$tmp/session")"
    common="\"build\":\"$SEQ $REV\",\"session\":\"$session\""
    printf '{%s}' "$common" >"$tmp/request"
    extra=''
    if [ "$mode" != fresh ]; then
        for key in router_id vless_uuid ssh_vless_uuid hub_token; do
            value="$(uci -q get "owrtremote.main.$key")"
            case "$value" in ''|*[!A-Za-z0-9._~-]*) die 'Не удалось проверить историческую идентичность' ;; esac
            case "$key" in router_id) field=id ;; vless_uuid) field=luci ;; ssh_vless_uuid) field=ssh ;; hub_token) field=token ;; esac
            extra="$extra,\"$field\":\"$value\""
        done
        [ "$(uci -q get owrtremote.main.hub_url | sed 's@/$@@')" = "$hub" ] || die 'Адрес существующего HUB отличается'
    fi
    # Send public keys through the scoped HTTPS claim. The HUB proves
    # possession via key exchange on the assigned loopback port after trial.
    pubs="$tmp/host-keys"
    : >"$pubs"
    for file in /etc/dropbear/dropbear_*_host_key /etc/ssh/ssh_host_*_key.pub; do
        [ -f "$file" ] && [ ! -L "$file" ] || continue
        case "$file" in *.pub) cat "$file" ;; *) dropbearkey -y -f "$file" 2>/dev/null ;; esac |
            awk '$1=="ssh-ed25519" || $1=="ssh-rsa" || $1 ~ /^ecdsa-sha2-nistp(256|384|521)$/ {
                if ($2 ~ /^[A-Za-z0-9+\/=]+$/ && length($2)<=1400) print $1 " " $2
            }' >>"$pubs"
    done
    keys="$(awk '!seen[$0]++ && n<4 {printf "%s\"%s\"",n?",":"",$0;n++}' "$pubs")"
    [ -n "$keys" ] || die 'Не удалось прочитать открытый SSH host key устройства'
    extra="$extra,\"host_keys\":[$keys]"
    printf '{%s,"code":"%s","mode":"%s"%s}' "$common" "$code" "$mode" "$extra" >"$tmp/claim"
    request claim "$tmp/claim" "$tmp/offer" || request resume "$tmp/request" "$tmp/offer" || die 'HUB не подтвердил карточку, приглашение или действующий профиль Xray'
fi
[ "$(jsonfilter -i "$tmp/offer" -e '@.mode')" = "$mode" ] || die 'Неверный режим'
# If preparation fails after authenticated claim, allow an immediate reissue.
# No raw error messages or device secrets are submitted as status details.
trap 'rc=$?; if [ "$rc" != 0 ]; then request abort "$tmp/request" "$tmp/abort" >/dev/null 2>&1 || true; fi; rm -rf "$tmp"' EXIT
if [ "$mode" = recovery ]; then
    [ ! -e /etc/owrt-remote/control/stopped ] || die 'Xray остановлен оператором'
    [ -z "$(uci -q changes owrtremote)" ] || die 'Есть несохранённые изменения UCI'
    for field in vps_host vps_port vps_transport reverse_tag ssh_reverse_tag; do
        case "$field" in reverse_tag) default=reverse-in ;; ssh_reverse_tag) default="$(uci -q get owrtremote.main.reverse_tag || echo reverse-in)-ssh" ;; vps_transport) default=tcp ;; *) default='' ;; esac
        actual="$(uci -q get "owrtremote.main.$field" || printf '%s' "$default")"
        [ "$actual" = "$(jsonfilter -i "$tmp/offer" -e "@.config.$field")" ] || die "Сохранённый профиль отличается: $field"
    done
    cfg="$(uci -q get owrtremote.main.xray_config || echo /etc/xray/owrt-remote-client.json)"
    case "$cfg" in /etc/xray/*) ;; *) die 'Неподтверждённый путь JSON' ;; esac
    [ -s "$cfg" ] && [ "$(readlink -f "$cfg")" = "$cfg" ] || die 'Не удалось проверить сохранённый JSON'
    for tag in vps-interconn vps-ssh-interconn; do
        for property in security network; do
            case "$property" in security) field=transport_security ;; network) field=vps_transport ;; esac
            [ "$(jsonfilter -i "$cfg" -e "@.outbounds[@.tag=\"$tag\"].streamSettings.$property")" = "$(jsonfilter -i "$tmp/offer" -e "@.config.$field")" ] || die "Профиль $tag отличается: $property"
        done
        if [ "$(jsonfilter -i "$tmp/offer" -e '@.config.transport_security')" = tls ]; then
            [ "$(jsonfilter -i "$cfg" -e "@.outbounds[@.tag=\"$tag\"].streamSettings.tlsSettings.serverName")" = "$(jsonfilter -i "$tmp/offer" -e '@.config.tls_server_name')" ] || die "Отличается SNI $tag"
        fi
        if [ "$(jsonfilter -i "$tmp/offer" -e '@.config.vps_transport')" = ws ]; then
            [ "$(jsonfilter -i "$cfg" -e "@.outbounds[@.tag=\"$tag\"].streamSettings.wsSettings.path")" = "$(jsonfilter -i "$tmp/offer" -e '@.config.vps_ws_path')" ] || die "Отличается WS path $tag"
        fi
    done
    [ "$(uci -q get owrtremote.main.hub_token)" = "$(jsonfilter -i "$tmp/offer" -e '@.config.hub_token')" ] ||
        die 'Recovery требует индивидуальных учётных данных'
fi
mkdir -p "$root"
chmod 700 "$root"
if [ "$old_lock" = 0 ]; then
    [ ! -L "$root/prepare.lock" ] || die 'Недопустимая блокировка'
    exec 9>>"$root/prepare.lock"
    flock -xn 9 || die 'Предыдущий мобильный установщик ещё работает'
fi
if [ "$same" != 1 ]; then
    scratch="$(mktemp -d "$root/.bundle.XXXXXX")"
    cp -Rp "$tmp/verified/." "$scratch/"
    if [ -d "$stage" ]; then
        previous="$(mktemp -d "$root/previous.XXXXXX")"
        mv "$stage" "$previous/bundle"
    fi
    mv "$scratch" "$stage"
    rm -f "$root/complete"
fi
printf '%s\n' "$hub" >"$root/hub"
cp "$tmp/request" "$root/request"
cp "$tmp/session" "$root/session"
printf '%s\n' "$ticket" >"$root/ticket"
rm -f "$root/complete"
if [ "$mode" = recovery ]; then sha256sum "$tmp/session" | cut -d' ' -f1 >"$root/recovery-id"; fi
cp "$tmp/key" "$stage/mobile.key"
mv "$tmp/offer" "$root/offer.new" && mv "$root/offer.new" "$root/offer"
if [ "$mode" != fresh ]; then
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
fi
if [ "$mode" = migration ]; then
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
ro_session_exec "$stage/mobile-worker.sh" </dev/null >"$root/worker.log" 2>&1 8>&8 9>&9 &
ro_follow_install "$!"
