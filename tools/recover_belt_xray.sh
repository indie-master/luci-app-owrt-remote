#!/bin/sh
# One-time, local rescue for the physically identified Router Orchestrator-3 ARM64 executable.
# --check validates in temporary files. --fetch explicitly requests the pinned IPK.
set -eu
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
mode=${1:---check}
case "$mode" in --check|--start) ;; *) fail 'Использование: sh recover_belt_xray.sh [--check|--start] [локальная копия Xray, .gz или --fetch]' ;; esac
[ "$#" -le 2 ] || exit 2
expected=2cf594abb603c59a4bcf664bdf87b9638bf50a966578eba1e8143a547b8da179
dir=/tmp/owrt-xray
dst=$dir/xray
backup=/etc/owrt-remote/belt-fork-3-backup
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || fail 'Требуется root на ARM64'
read -r seq rev < /usr/share/owrt-remote/belt-agent-build
[ "$seq" = 3 ] && [ "$rev" = 990ed6897bdaf0c3208c37b746b048e16ff39f87 ] || fail 'Требуется принятая сборка Router Orchestrator 3'
(cd "$backup" && sha256sum -c runtime.sha256 >/dev/null) || fail 'Ошибка проверки локальной резервной копии'
[ "$(cat "$backup/xray-binary.sha256")" = "$expected" ] || fail 'SHA256 Xray устройства отличается'
configured="$(uci -q get owrtremote.main.xray_bin || printf /usr/bin/xray)"
case "$configured" in
    "$dst") ;;
    /usr/bin/xray)
        # Historical agents also selected the RAM path when their configured
        # default was absent. Never displace a competing executable.
        for other in /usr/bin/xray /usr/bin/xray-core /usr/local/bin/xray /opt/bin/xray /tmp/owrt-xray/xray_softfloat /tmp/xray /tmp/xray_softfloat; do
            [ ! -e "$other" ] && [ ! -L "$other" ] || fail 'Обнаружен другой путь Xray'
        done
        if command -v xray >/dev/null || command -v xray-core >/dev/null; then fail 'Обнаружен другой Xray в PATH'; fi ;;
    *) fail 'Другой путь Xray в UCI' ;;
esac
case "$(uci -q get owrtremote.main.wan_direct || echo 0)" in 0|'') ;; *) fail 'Для этого восстановления требуется прежний профиль без WAN Direct' ;; esac
[ -z "$(uci -q changes owrtremote)" ] && [ ! -e /etc/owrt-remote/control/stopped ] || fail 'Есть несохранённые изменения или ручная остановка'
case "$(uci -q get owrtremote.main.enabled)" in 1|yes|enabled|true|on) ;; *) fail 'Служба отключена' ;; esac
[ ! -e /etc/owrt-remote/belt-pending-stage ] && [ ! -d /tmp/owrt-remote-control/worker-lock ] &&
    [ ! -d /tmp/owrt-remote-control/dispatch-lock ] || fail 'Выполняется транзакция'
root_owned() {
    [ ! -L "$1" ] && LC_ALL=C ls -nd "$1" | awk 'NR==1 {ok=($3==0 && substr($1,6,1)!="w" && substr($1,9,1)!="w")} END{exit !ok}'
}
lock=/tmp/owrt-remote-panel-update/lock
[ ! -L "${lock%/*}" ] && mkdir -p "${lock%/*}" && root_owned "${lock%/*}" && mkdir "$lock" || fail 'Занята блокировка обновления'
scratch=''
package=''
trap '[ -z "$scratch" ] || rm -f "$scratch"; [ -z "$package" ] || rm -f "$package"; rmdir "$lock"' EXIT
trap 'exit 1' HUP INT TERM
[ ! -L "$dir" ] && [ ! -L "$dst" ] || fail 'Небезопасный путь Xray'
mkdir -p "$dir"
root_owned "$dir" ||
    fail 'Каталог Xray доступен для записи другим пользователям'
config="$(uci -q get owrtremote.main.xray_config || echo /etc/xray/owrt-remote-client.json)"
[ -f "$config" ] || fail 'Нет текущего JSON Xray'
digest() { sha256sum "$1" | cut -d' ' -f1; }
if [ ! -e "$dst" ]; then
    # The uncompressed output must fit in both tmpfs and available memory.
    scratch="$(mktemp "$dir/.belt-rescue.XXXXXX")"
    free="$(df -Pk "$dir" | awk 'END {print $4}')"
    mem="$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
    [ "$free" -le "$mem" ] || free=$mem
    [ "$free" -gt 8192 ] || fail 'Недостаточно RAM'
    limit=$(((free - 8192) * 1024))
    [ "$limit" -le 67108864 ] || limit=67108864
    found=0
    src_arg=${2:-}
    if [ "$src_arg" = --fetch ]; then
        asset=openwrt-xray_26.10.21-1_aarch64_cortex-a53.ipk
        expected_ipk=f5d12a986cf63cbbf31a16881de27389879f6ffbfc1998529cc8f1d92ab56a16
        catalog=/etc/owrt-remote/xray-trusted-catalog
        openssl pkeyutl -verify -pubin -inkey /etc/owrt-remote/xray-update-public-key.pem -rawin \
            -in "$catalog" -sigfile "$catalog.sig" >/dev/null &&
            grep -Fxq "v26.10.21 $asset $expected_ipk" "$catalog" || fail 'Нет подписанной записи точного пакета'
        [ "$free" -ge 55296 ] || fail 'Для загрузки и распаковки требуется 54 МиБ RAM и tmpfs'
        package="$(mktemp "$dir/.belt-package.XXXXXX")"
        curl -q --proto '=https' --proto-redir '=https' --location --fail --silent --show-error \
            --connect-timeout 8 --max-time 120 --max-filesize 10840421 --output "$package" \
            "https://github.com/yichya/openwrt-xray/releases/download/v26.10.21/$asset" || fail 'Не удалось получить точный пакет'
        [ "$(digest "$package")" = "$expected_ipk" ] || fail 'Ошибка SHA256 пакета'
        tar -xzOf "$package" ./data.tar.gz | tar -xzOf - ./usr/bin/xray | head -c "$limit" >"$scratch"
        [ "$(digest "$scratch")" = "$expected" ] || fail 'Ошибка SHA256 распакованного Xray'
        found=1
    fi
    for src in "$src_arg" /etc/owrt-remote/xray-boot/xray-"$expected" \
        /overlay/owrt-remote/xray-cache/*."$expected".gz /etc/owrt-remote/xray-cache/*."$expected".gz; do
        [ -z "$package" ] || break
        [ -f "$src" ] && [ ! -L "$src" ] || continue
        case "$src" in *.gz) gzip -dc "$src" | head -c "$limit" >"$scratch" ;;
            *) head -c "$limit" "$src" >"$scratch" ;; esac
        [ "$(digest "$scratch")" = "$expected" ] || continue
        found=1
        break
    done
    [ "$found" = 1 ] || [ "$(digest "$scratch")" = "$expected" ] || fail 'Нет копии с проверенным SHA256. Передайте точный бинарник или gzip через проверенный SSH.'
    bin=$scratch
    chmod 700 "$bin"
else
    [ -f "$dst" ] && root_owned "$dst" || fail 'Небезопасный существующий Xray'
    bin=$dst
fi
[ "$(digest "$bin")" = "$expected" ] || fail 'SHA256 отличается, существующий файл сохранён'
"$bin" version | grep -Eq '^Xray 26[.]10[.]21( |$)' || fail 'Ошибка версии Xray'
"$bin" run -test -config "$config" >/dev/null || fail 'Xray отверг текущий JSON'
printf '%s\n' "Проверены Xray 26.10.21, SHA256 $expected и текущий JSON"
[ "$mode" = --start ] || exit 0
state() { ubus call service list '{"name":"owrt-remote"}'; }
snapshot="$(state)" || fail 'Состояние службы procd недоступно'
pid="$(printf '%s' "$snapshot" | jsonfilter -e '@["owrt-remote"].instances.xray.pid' || true)"
active=0
case "$pid" in
    '') ;;
    *[!0-9]*|0) fail 'Недостоверный PID procd' ;;
    *) if [ -d "/proc/$pid" ]; then
        [ "$(digest "/proc/$pid/exe")" = "$expected" ] &&
            tr '\000' '\n' <"/proc/$pid/cmdline" | grep -Fxq -- "$config" ||
            fail 'Действующий процесс отличается от ожидаемого Xray'
        active=1
    fi ;;
esac
[ ! -e /etc/owrt-remote/control/stopped ] || fail 'Xray остановлен оператором'
# The old agent renders JSON during service startup. Refuse to start it if
# that operation would change the working profile saved on this router.
preview="$(/usr/sbin/owrt-remote render-client --preview | sha256sum | cut -d' ' -f1)"
[ "$preview" = "$(digest "$config")" ] || fail 'Генератор Router Orchestrator 3 изменил бы действующий JSON; нужна проверка оператора'
if [ -n "$scratch" ]; then
    # Never overwrite a file created concurrently, including a symlink.
    ln "$scratch" "$dst" || fail 'Путь Xray уже занят'
fi
[ "$(/usr/sbin/owrt-remote status | sed -n 's/^xray_bin: //p')" = "$dst" ] || fail 'Агент выбрал другой бинарник'
if [ "$active" = 1 ]; then echo 'Проверенная сборка уже работает'; exit 0; fi
/etc/init.d/owrt-remote start || fail 'Ошибка procd'
i=0
while [ "$i" -lt 30 ]; do
    pid="$(state | jsonfilter -e '@["owrt-remote"].instances.xray.pid' || true)"
    case "$pid" in ''|*[!0-9]*) ;; *)
        if [ "$(digest "/proc/$pid/exe" 2>/dev/null)" = "$expected" ] &&
            tr '\000' '\n' <"/proc/$pid/cmdline" | grep -Fxq -- "$config"; then
            echo 'procd запустил проверенный Xray. Проверьте LuCI и SSH через HUB.'
            exit 0
        fi ;;
    esac
    sleep 1
    i=$((i + 1))
done
fail 'Запуск за 30 секунд не подтверждён. Проверьте logread и выбранный WAN.'
