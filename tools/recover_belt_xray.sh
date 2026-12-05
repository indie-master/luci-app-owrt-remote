#!/bin/sh
# One-time, local rescue for the physically identified Belt-3 ARM64 executable.
# Read-only unless --start is supplied. Never downloads or installs a service.
set -eu
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
mode=${1:---check}
case "$mode" in --check|--start) ;; *) fail 'Использование: sh recover_belt_xray.sh [--check|--start] [локальная копия Xray или .gz]' ;; esac
[ "$#" -le 2 ] || exit 2
expected=2cf594abb603c59a4bcf664bdf87b9638bf50a966578eba1e8143a547b8da179
dir=/tmp/owrt-xray
dst=$dir/xray
backup=/etc/owrt-remote/belt-fork-3-backup
[ "$(id -u)" = 0 ] && [ "$(uname -m)" = aarch64 ] || fail 'Требуется root на ARM64'
read -r seq rev < /usr/share/owrt-remote/belt-agent-build
[ "$seq" = 3 ] && [ "$rev" = 990ed6897bdaf0c3208c37b746b048e16ff39f87 ] || fail 'Требуется принятая сборка Belt 3'
(cd "$backup" && sha256sum -c runtime.sha256 >/dev/null) || fail 'Ошибка проверки локальной резервной копии'
[ "$(cat "$backup/xray-binary.sha256")" = "$expected" ] || fail 'SHA256 Xray устройства отличается'
case "$(uci -q get owrtremote.main.xray_bin || true)" in ''|/usr/bin/xray|/tmp/owrt-xray/xray) ;; *) fail 'Другой путь Xray в UCI' ;; esac
[ -z "$(uci -q changes owrtremote)" ] && [ ! -e /etc/owrt-remote/control/stopped ] || fail 'Есть несохранённые изменения или ручная остановка'
case "$(uci -q get owrtremote.main.enabled)" in 1|yes|enabled|true|on) ;; *) fail 'Служба отключена' ;; esac
[ ! -e /etc/owrt-remote/belt-pending-stage ] && [ ! -d /tmp/owrt-remote-control/worker-lock ] &&
    [ ! -d /tmp/owrt-remote-control/dispatch-lock ] || fail 'Выполняется транзакция'
lock=/tmp/owrt-remote-panel-update/lock
[ ! -L "${lock%/*}" ] && mkdir -p "${lock%/*}" && mkdir "$lock" || fail 'Занята блокировка обновления'
scratch=''
trap '[ -z "$scratch" ] || rm -f "$scratch"; rmdir "$lock"' EXIT
trap 'exit 1' HUP INT TERM
[ ! -L "$dir" ] && [ ! -L "$dst" ] || fail 'Небезопасный путь Xray'
mkdir -p "$dir"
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
    for src in "${2:-}" /etc/owrt-remote/xray-boot/xray-"$expected" \
        /overlay/owrt-remote/xray-cache/*."$expected".gz /etc/owrt-remote/xray-cache/*."$expected".gz; do
        [ -f "$src" ] && [ ! -L "$src" ] || continue
        case "$src" in *.gz) gzip -dc "$src" | head -c "$limit" >"$scratch" ;;
            *) head -c "$limit" "$src" >"$scratch" ;; esac
        [ "$(digest "$scratch")" = "$expected" ] || continue
        found=1
        break
    done
    [ "$found" = 1 ] || fail 'Нет копии с проверенным SHA256. Передайте точный бинарник или gzip через проверенный SSH.'
    bin=$scratch
    chmod 700 "$bin"
else
    bin=$dst
fi
[ "$(digest "$bin")" = "$expected" ] || fail 'SHA256 отличается, существующий файл сохранён'
"$bin" version | grep -Eq '^Xray 26[.]10[.]21( |$)' || fail 'Ошибка версии Xray'
"$bin" run -test -config "$config" >/dev/null || fail 'Xray отверг текущий JSON'
printf '%s\n' "Проверены Xray 26.10.21, SHA256 $expected и текущий JSON"
[ "$mode" = --start ] || exit 0
if [ -n "$scratch" ]; then
    # Never overwrite a file created concurrently, including a symlink.
    ln "$scratch" "$dst" || fail 'Путь Xray уже занят'
fi
state() { ubus call service list '{"name":"owrt-remote"}'; }
pid="$(state | jsonfilter -e '@["owrt-remote"].instances.xray.pid' || true)"
if [ -n "$pid" ] && [ -f "/proc/$pid/exe" ] && [ "$(digest "/proc/$pid/exe")" = "$expected" ]; then
    echo 'Проверенная сборка уже работает'
    exit 0
fi
[ ! -e /etc/owrt-remote/control/stopped ] || fail 'Xray остановлен оператором'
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
