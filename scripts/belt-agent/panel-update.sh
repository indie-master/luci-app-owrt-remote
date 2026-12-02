#!/bin/sh
# Preserve the original CGI/ LuCI status protocol. Installation is performed
# through the trusted Belt bundle, never by polling upstream main.
set -eu
build="$(cat "${OWRT_PANEL_ROOT:-}/usr/share/owrt-remote/belt-agent-build" 2>/dev/null || true)"
sequence=${build%% *}
case "$sequence" in ''|*[!0-9]*) sequence=0 ;; esac
case "${1:-}" in
    status|check)
        printf '{"ok":true,"status":"idle","installed_version":"v126","fork_revision":%s,"message":"Обновления Belt проверяются и устанавливаются через HUB."}\n' "$sequence" ;;
    *) printf '{"ok":false,"status":"failed","message":"Для установки требуется проверенный комплект Belt."}\n'; exit 2 ;;
esac
