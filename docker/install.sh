#!/usr/bin/env sh
# Use a reviewed, full Git SHA for the unified installer.
set -eu
if [ "${1:-}" = --unified ]; then
    shift
    commit=${1:-}
    case "$commit" in
        *[!0-9a-f]*|'') echo "A full Git SHA is required" >&2; exit 2 ;;
    esac
    [ "${#commit}" -eq 40 ] || { echo "A full Git SHA is required" >&2; exit 2; }
    shift
    [ "$(id -u)" -eq 0 ] || { echo "Run the installer as root" >&2; exit 2; }
    [ "$(uname -m)" = x86_64 ] || { echo "Linux amd64 is required" >&2; exit 2; }
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    export PYTHONDONTWRITEBYTECODE=1
    unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
    umask 077
    for package in git python3; do
        if ! command -v "$package" >/dev/null; then
            case " $* " in
                *" --preflight "*) echo "Missing dependency: $package" >&2; exit 2 ;;
            esac
            . /etc/os-release
            case "${ID:-}/${VERSION_ID:-}" in
                ubuntu/24.04|debian/12) ;;
                *) echo "Ubuntu 24.04 or Debian 12 is required" >&2; exit 2 ;;
            esac
            apt-get update </dev/null
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-upgrade "$package" </dev/null
        fi
    done
    scratch=$(mktemp -d)
    trap 'rm -rf -- "$scratch"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    repo=https://github.com/indie-master/luci-app-owrt-remote.git
    git init -q "$scratch"
    git -C "$scratch" remote add origin "$repo"
    git -C "$scratch" fetch --no-tags --depth=1 origin "$commit"
    git -C "$scratch" checkout --quiet --detach FETCH_HEAD
    [ "$(git -C "$scratch" rev-parse HEAD)" = "$commit" ]
    python3 "$scratch/docker/install_unified.py" "$commit" "$@"
    exit
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 "$SCRIPT_DIR/manager.py" install "$@"
