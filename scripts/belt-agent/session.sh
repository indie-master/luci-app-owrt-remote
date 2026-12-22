# Inlined into signed loaders and installer. Never install a global setsid shim.
# Called in the background only. exec keeps the worker PID and inherited locks.
ro_session_exec() {
    case "$ro_backend" in
        native) exec setsid sh "$@" ;;
        busybox) exec /bin/busybox setsid sh "$@" ;;
        nixio)
            unset LUA_INIT LUA_PATH LUA_CPATH
            exec /usr/bin/lua - "$@" <<'RO_SESSION_LUA'
package.cpath = "/usr/lib/lua/?.so"
package.path = ""
local n = require("nixio")
assert(n.setsid())
assert(n.exec("/bin/sh", unpack(arg)))
RO_SESSION_LUA
            ;;
        *) return 1 ;;
    esac
}

ro_session_select() {
    local child
    for ro_backend in native busybox nixio; do
        ro_session_exec -c '
            read -r pid comm state parent group sid rest </proc/self/stat || exit 1
            [ "$pid" = "$group" ] && [ "$pid" = "$sid" ] &&
            [ "$1" = "argument with spaces" ] &&
            [ -e /proc/self/fd/8 ] && [ -e /proc/self/fd/9 ]
        ' sh "argument with spaces" 8</dev/null 9</dev/null </dev/null >/dev/null 2>&1 &
        child=$!
        if wait "$child"; then return 0; fi
    done
    ro_backend=''
    return 1
}
