# Once the worker owns the transaction, losing the terminal must not abort it.
ro_follow_install() {
    local pid="$1" elapsed=0 line step label
    trap 'rm -rf "$tmp"' EXIT
    exec 8>&- 9>&-
    printf 'Журнал: %s/worker.log\n' "$root"
    if [ ! -t 1 ] || [ "${RO_INSTALL_DETACH:-0}" = 1 ]; then
        printf 'Установка в фоне. Результат: %s/result\n' "$root"
        return 0
    fi
    trap 'echo "Проверяйте результат в HUB"; exit 0' HUP TERM INT
    while :; do
        line="$(head -n 1 "$root/result" 2>/dev/null || true)"
        case "$line" in
            PASS*) printf '\n%s\n' "$line"; return 0 ;;
            FAIL*|HOLD*) printf '\n%s\n' "$line" >&2; return 1 ;;
        esac
        if ! kill -0 "$pid" 2>/dev/null; then
            # Re-read after the worker exits, including the final atomic rename.
            line="$(head -n 1 "$root/result" 2>/dev/null || true)"
            case "$line" in
                PASS*) printf '\n%s\n' "$line"; return 0 ;;
                FAIL*|HOLD*) printf '\n%s\n' "$line" >&2 ;;
                *) printf '\nНе удалось подтвердить установку. Проверьте журнал и HUB.\n' >&2 ;;
            esac
            return 1
        fi
        if [ "$elapsed" -ge 300 ]; then
            printf '\nРезультат ещё не получен. Продолжайте наблюдение в HUB.\n'
            return 0
        fi
        step="$(tail -n 30 "$root/worker.log" 2>/dev/null | sed -n 's/^INFO \[RO_INSTALL\] //p' | tail -n 1)"
        case "$step" in
            packages) label='Подготовка Xray' ;;
            baseline) label='Проверка профиля' ;;
            install) label='Установка и проверка LuCI / SSH' ;;
            verify) label='Подтверждение HUB и Global Logs' ;;
            rollback_pending) label='Восстановление' ;;
            *) label='Подготовка агента' ;;
        esac
        printf '\r%3d с · %s                    ' "$elapsed" "$label"
        sleep 2
        elapsed=$((elapsed+2))
    done
}
