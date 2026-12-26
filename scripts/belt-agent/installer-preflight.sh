ro_info() { printf 'INFO [%s] %s\n' "$1" "$2"; }
ro_ok() { printf 'OK [%s] %s\n' "$1" "$2"; }
ro_fail() { printf 'FAIL [%s] %s\n' "$1" "$2" >&2; exit 1; }

ro_platform() {
    local config=/etc/openwrt_release amount directory
    ro_release="$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" "$config")"
    ro_abi="$(sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" "$config")"
    ro_target="$(sed -n "s/^DISTRIB_TARGET='\([^']*\)'$/\1/p" "$config")"
    case "$ro_release" in 23.05.*|24.10.*) ;; *) ro_fail RO_PLATFORM "Версия OpenWrt ${ro_release:-неизвестна} вне проверенной матрицы"; esac
    case "$ro_abi" in aarch64_cortex-a53|mipsel_24kc) ;; *) ro_fail RO_ABI "ABI ${ro_abi:-неизвестен} вне проверенной матрицы"; esac
    amount="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
    case "$amount" in ''|*[!0-9]*) ro_fail RO_RAM 'Не удалось прочитать MemAvailable' ;; esac
    [ "$amount" -ge 16384 ] || ro_fail RO_RAM "Доступно $amount КиБ, требуется 16384 КиБ"
    for directory in /root /overlay /tmp; do
        if [ ! -d "$directory" ] && [ "$directory" = /overlay ]; then continue; fi
        amount="$(df -Pk "$directory" | awk 'END{print $4}')"
        case "$amount" in ''|*[!0-9]*) ro_fail RO_DISK "Не удалось измерить $directory" ;; esac
        [ "$amount" -ge 8192 ] || ro_fail RO_DISK "$directory: доступно $amount КиБ, требуется 8192 КиБ"
    done
    ro_ok RO_PLATFORM "OpenWrt $ro_release · ABI $ro_abi"
}

ro_dependencies() {
    local work="$1" deps='' pair conf plan kernel
    for pair in openssl:openssl-util curl:curl flock:flock jsonfilter:jsonfilter; do
        command -v "${pair%:*}" >/dev/null || deps="$deps ${pair#*:}"
    done
    if ! ro_session_select; then
        [ -x /usr/bin/lua ] || deps="$deps lua"
        [ -r /usr/lib/lua/nixio.so ] || deps="$deps luci-lib-nixio"
        [ -n "$deps" ] || ro_fail RO_SESSION 'Невозможно создать сессию с сохранением блокировок'
    fi
    [ -n "$deps" ] || { ro_ok RO_PACKAGES 'Команды уже установлены'; return; }
    command -v opkg >/dev/null || ro_fail RO_PACKAGES 'Нужен штатный opkg'
    awk '$1=="option" && $2=="check_signature" {
        if(NF>2 && $3!="1" && $3!="true" && $3!~/^#/) exit 1; enabled=1
    } END {if(!enabled) exit 1}' /etc/opkg.conf || ro_fail RO_FEEDS 'Проверка подписей opkg не подтверждена'
    kernel="$(uname -r)" || ro_fail RO_FEEDS 'Не удалось определить версию ядра'
    for conf in /etc/opkg.conf /etc/opkg/*.conf; do
        [ -f "$conf" ] || continue
        awk -v release="$ro_release" -v abi="$ro_abi" -v target="$ro_target" -v kernel="$kernel" '
          $1=="option" && $2=="check_signature" && NF>2 && $3!="1" && $3!="true" && $3!~/^#/ {exit 1}
          $1=="src" || $1=="src/gz" {
            base="https://downloads.openwrt.org/releases/" release "/"
            if(index($3, base)!=1) exit 1
            rest=substr($3,length(base)+1)
            if(rest=="targets/" target "/packages") next
            # OpenWrt 24.10 publishes signed kmods under the target/kernel ABI.
            # Accept only this firmware target and running kernel, never a
            # foreign version, traversal, extra path, or unsigned mirror.
            kprefix="targets/" target "/kmods/" kernel "-"
            if(target!="" && kernel!="" && index(rest,kprefix)==1) {
                suffix=substr(rest,length(kprefix)+1)
                n=split(suffix,parts,"-")
                if(n==2 && parts[1]~/^[0-9]+$/ && length(parts[2])==32 && parts[2]~/^[a-f0-9]+$/) next
                exit 1
            }
            if(index(rest,"packages/" abi "/")!=1 || rest!~/^[A-Za-z0-9_\/-]+$/) exit 1
          }' "$conf" || ro_fail RO_FEEDS 'Настроен источник вне штатных подписанных репозиториев для этой версии и ABI'
    done
    ro_info RO_PACKAGES "Недостающие пакеты:$deps"
    plan="$work/package-plan"
    opkg update >"$plan" 2>&1 || ro_fail RO_FEEDS 'Обновление индексов не удалось. Проверьте DNS, время и доступ к репозиториям OpenWrt'
    if ! opkg --noaction install $deps >"$plan" 2>&1; then
        for pair in $deps; do
            if grep -Fq "Unknown package '$pair'" "$plan"; then
                ro_fail RO_PACKAGE_PLAN "В подписанных индексах нет пакета $pair ($ro_release, $ro_abi)"
            fi
        done
        ro_fail RO_PACKAGE_PLAN "Не удалось рассчитать зависимости:$deps"
    fi
    if grep -Eiq 'upgrading|downgrading|removing|reinstalling|replacing|collected errors|conflicts' "$plan"; then
        ro_fail RO_PACKAGE_PLAN 'План меняет установленные пакеты или содержит конфликт'
    fi
    # Emit only package/version from the approved plan, never raw feed output.
    awk '/^Installing / {print "INFO [RO_PACKAGE_PLAN] " $2 " " $3; changes++}
        END{if(!changes) exit 1}' "$plan" || ro_fail RO_PACKAGE_PLAN 'Отсутствующие команды не входят в рассчитанный план'
    opkg install $deps >"$plan" 2>&1 || ro_fail RO_PACKAGES 'Установка не завершена. Проверьте opkg и свободное место перед повтором'
    ro_session_select || ro_fail RO_SESSION 'Не удалось проверить запуск фонового установщика и отката'
    for pair in openssl curl flock jsonfilter; do
        command -v "$pair" >/dev/null || ro_fail RO_PACKAGES "После установки отсутствует $pair"
    done
    ro_ok RO_PACKAGES 'Недостающие пакеты установлены'
}
