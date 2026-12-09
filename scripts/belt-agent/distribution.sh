# A project distribution is unconfigured and uses a separate verified key.
# Only this fixed private stage can enter the code-only installer path.
distribution_stage=/root/.ro-distribution/bundle

distribution_matches() (
    dir="$distribution_stage"
    [ -s "$dir/complete" ] && [ -f "$dir/mobile.key" ] && [ "$(readlink -f "$dir")" = "$dir" ] || exit 1
    safe "$dir/mobile.key"
    openssl pkeyutl -verify -pubin -inkey "$dir/mobile.key" -rawin \
        -in "$dir/router-update.manifest" -sigfile "$dir/router-update.manifest.sig" >/dev/null 2>&1 || exit 1
    [ "$(cat "$dir/complete")" = "$(digest "$dir/router-update.manifest")" ] || exit 1
    tail -n +4 "$dir/router-update.manifest" | while read -r hash mode name; do
        case "$name" in ''|/*|*..*|*[!A-Za-z0-9_./-]*) exit 1 ;; esac
        safe "/$name"
        [ -f "/$name" ] && [ "$(digest "/$name")" = "$hash" ] || exit 1
    done
)

distribution_preflight() {
    local path
    pilot_platform
    [ "$was_running" = 0 ] || die 'RO_DISTRIBUTION: agent already running'
    for path in $paths etc/config/owrtremote etc/owrt-remote/belt-agent-public-key.pem \
        etc/owrt-remote/belt-release-sequence etc/rc.d/S99owrt-remote; do
        safe "/$path"
        [ ! -e "/$path" ] || die 'RO_DISTRIBUTION: existing installation requires an Owner invitation'
    done
}
