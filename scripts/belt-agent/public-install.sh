#!/bin/sh
# Execute only after comparing this loader's SHA256 through an independent channel.
set -eu
set +x
umask 077
# RO_PREFLIGHT
sequence=@SEQUENCE@
revision=@REVISION@
pin=${1:-}
case "$pin" in *[!a-f0-9]*) ro_fail RO_TRUST 'Неверный отпечаток ключа дистрибутива' ;; esac
[ "${#pin}" = 64 ] && [ "$(id -u)" = 0 ] || ro_fail RO_TRUST 'Требуются root и независимо полученный SHA256 ключа'
unset OWRT_V126_TEST_ROOT OWRT_REMOTE_CONFIG_DIR OWRT_REMOTE_CONFIG_DELTA
ro_platform
belt_legacy_transaction_active && ro_fail RO_TRANSACTION 'Завершите прежнюю транзакцию миграции'
root=/root/.ro-distribution
stage=$root/bundle
tmp="$(mktemp -d /tmp/ro-public.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
ro_dependencies "$tmp"
exec 8</root
flock -xn 8 || ro_fail RO_TRANSACTION 'Установка уже выполняется'
[ ! -e /etc/config/owrtremote ] && [ ! -L "$root" ] && [ ! -L "$stage" ] ||
    ro_fail RO_STATE 'Настроенный агент обновляйте через HUB'
base=https://github.com/indie-master/luci-app-owrt-remote/releases/download/router-orchestrator-public-$sequence
fetch() {
    curl -q --proto '=https' --proto-redir '=https' --location --fail --silent --show-error \
        --connect-timeout 5 --max-time 60 --max-filesize "$3" -o "$2" "$base/$1"
}
ro_info RO_FETCH 'Получение публичного дистрибутива'
fetch ro-distribution.pem "$tmp/key" 256 && fetch ro-distribution.manifest "$tmp/manifest" 1024 &&
    fetch ro-distribution.manifest.sig "$tmp/signature" 64 || ro_fail RO_FETCH 'Публичный подписанный дистрибутив недоступен'
openssl pkey -pubin -in "$tmp/key" -outform DER -out "$tmp/der" 2>/dev/null &&
    [ "$(sha256sum "$tmp/der" | cut -d' ' -f1)" = "$pin" ] &&
    openssl pkeyutl -verify -pubin -inkey "$tmp/key" -rawin -in "$tmp/manifest" -sigfile "$tmp/signature" >/dev/null ||
    ro_fail RO_TRUST 'Подпись или закреплённый отпечаток не совпадает'
[ "$(sed -n '1p' "$tmp/manifest")" = "$sequence $revision" ] || ro_fail RO_VERSION 'Дистрибутив отличается от загрузчика'
expected="$(sed -n '2p' "$tmp/manifest")"
case "$expected" in *[!a-f0-9]*) ro_fail RO_TRUST 'Некорректный digest комплекта' ;; esac
[ "${#expected}" = 64 ] || ro_fail RO_TRUST 'Некорректный digest комплекта'
fetch ro-agent.tar.gz "$tmp/bundle" 2097152 &&
    [ "$(sha256sum "$tmp/bundle" | cut -d' ' -f1)" = "$expected" ] || ro_fail RO_TRUST 'Комплект недоступен или повреждён'
tar -tzf "$tmp/bundle" >"$tmp/names" &&
awk '/[^A-Za-z0-9_.\/-]|^\/|(^|\/)\.\.?($|\/)|\/\/|\/$/ || seen[$0]++ {exit 1} END{if(NR>128) exit 1}' "$tmp/names" &&
    tar -tvzf "$tmp/bundle" | awk 'substr($0,1,1)!="-" {exit 1}' || ro_fail RO_ARCHIVE 'Недопустимый инвентарь файлов'
mkdir "$tmp/agent"
tar -xzf "$tmp/bundle" -C "$tmp/agent"
cp "$tmp/key" "$tmp/agent/mobile.key"
(
    cd "$tmp/agent"
    openssl pkeyutl -verify -pubin -inkey mobile.key -rawin -in local.manifest -sigfile local.manifest.sig >/dev/null &&
        tail -n +2 local.manifest | sha256sum -c - >/dev/null
) || ro_fail RO_TRUST 'Подписанный установщик повреждён'
ro_ok RO_TRUST 'Каталог и комплект проверены'
if [ -e "$stage" ]; then
    cmp -s "$tmp/agent/mobile.key" "$stage/mobile.key" &&
        cmp -s "$tmp/agent/local.manifest" "$stage/local.manifest" ||
        ro_fail RO_VERSION 'Уже подготовлен другой дистрибутив. Подключите устройство и обновите агент через HUB'
else
    [ ! -e /etc/owrt-remote/belt-pending-stage ] || ro_fail RO_TRANSACTION 'Требуется штатное восстановление'
    mkdir -p "$root"
    incoming="$(mktemp -d "$root/incoming.XXXXXX")"
    cp -R "$tmp/agent/." "$incoming/"
    sync
    mv "$incoming" "$stage"
    sync
fi
# The detached worker must use its persistent, verified script after SSH exits.
[ -f "$stage/install.sh" ] && [ ! -L "$stage/install.sh" ] &&
    cmp -s "$tmp/agent/install.sh" "$stage/install.sh" || ro_fail RO_TRUST 'Файл установщика в staging изменился' 
if [ -e /etc/owrt-remote/belt-pending-stage ]; then
    [ "$(cat /etc/owrt-remote/belt-pending-stage)" = "$stage" ] || ro_fail RO_TRANSACTION 'Выполняется другое восстановление'
    sh "$stage/install.sh" recover "$stage" || ro_fail RO_ROLLBACK 'Требуется локальная проверка восстановления'
fi
ro_info RO_INSTALL 'Установка проверенных файлов агента'
setsid sh "$stage/install.sh" install "$stage" >"$root/worker.log" 2>&1 </dev/null 8>&8 &
worker=$!
trap 'printf "%s\n" "INFO [RO_INSTALL] Операция продолжится. Журнал: /root/.ro-distribution/worker.log"; exit 1' HUP INT TERM
wait "$worker" || ro_fail RO_INSTALL 'Установка не подтверждена. Журнал: /root/.ro-distribution/worker.log'
ro_ok RO_INSTALL 'Агент установлен. Для подключения получите приглашение Owner и выполните ro connect'
