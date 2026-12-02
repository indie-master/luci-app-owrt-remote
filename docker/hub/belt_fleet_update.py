"""Belt-specific operations for the existing RouterUpdateManager queue."""
import base64
from functools import lru_cache
import hashlib
import http.client
import json
import shlex
import socket

from belt_release import verify, verify_asset

COMMAND = "belt-signed"
STAGE_LIMIT = 2 * 1024**2


@lru_cache(maxsize=8)
def cached_offer(raw, signature, key, key_inode, key_mtime, minimum, previous):
    return verify(raw, signature, key, minimum=minimum, previous_digest=previous)


def small(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Oversized update metadata: {path.name}")
    return data


def offer(state, *, with_agent=False):
    stage = state / "belt-release"
    raw = small(stage / "belt-release.json", 16384)
    signature = small(stage / "belt-release.json.sig", 64)
    marker = state / "belt-hub-release.json"
    previous = json.loads(small(marker, 1024)) if marker.exists() else {}
    key = state / "belt-agent-public-key.pem"
    identity = key.stat()
    if with_agent:
        data = verify(raw, signature, key, minimum=previous.get("sequence", 0),
                      previous_digest=previous.get("sha256"))
    else:
        data = cached_offer(raw, signature, key, identity.st_ino, identity.st_mtime_ns,
                            previous.get("sequence", 0), previous.get("sha256"))

    if not with_agent:
        return data
    path = stage / "belt-agent.tar.gz"
    if data["assets"][path.name]["size"] > STAGE_LIMIT:
        raise ValueError("Bundle exceeds the current SSH staging limit")
    verify_asset(data, path)
    package = path.read_bytes()
    if hashlib.sha256(package).hexdigest() != data["assets"][path.name]["sha256"]:
        raise ValueError("Signed package changed during staging")
    return data, package


def strict_ssh(args, state):
    path = state / "belt-known_hosts"
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o022:
        raise ValueError("Install the operator-verified Belt SSH known_hosts first")
    return [("StrictHostKeyChecking=yes" if item == "StrictHostKeyChecking=no" else
             "UserKnownHostsFile=" + str(path) if item == "UserKnownHostsFile=/dev/null" else item)
            for item in args]


def prepare_script(row, task_id, data, package):
    if any(ch not in "0123456789abcdef-" for ch in task_id):
        raise ValueError("Invalid task identity")
    stage = "/root/.belt-update-" + task_id
    identity = hashlib.sha256("\0".join(str(row[key]) for key in ("id", "vless_uuid", "ssh_vless_uuid")).encode()).hexdigest()
    digest = data["assets"]["belt-agent.tar.gz"]["sha256"]
    encoded = base64.b64encode(package).decode("ascii")
    encoded = "\n".join(encoded[i:i + 76] for i in range(0, len(encoded), 76))
    return stage, f"""set -eu
umask 077
for tool in uci openssl base64 sha256sum tar setsid; do
    command -v "$tool" >/dev/null || {{ echo "Required tool missing: $tool"; exit 1; }}
done
key=/etc/owrt-remote/belt-agent-public-key.pem
[ -f "$key" ] && [ ! -L "$key" ] || {{ echo 'Belt public key needs trusted enrollment'; exit 1; }}
actual=$(printf '%s\\000%s\\000%s' "$(uci -q get owrtremote.main.router_id)" \\
    "$(uci -q get owrtremote.main.vless_uuid)" "$(uci -q get owrtremote.main.ssh_vless_uuid)" | sha256sum)
[ "${{actual%% *}}" = {identity} ] || {{ echo 'Wrong device on pinned reverse SSH port'; exit 1; }}
stage={shlex.quote(stage)}
mkdir "$stage"
trap 'rm -rf "$stage"' EXIT
cd "$stage"
base64 -d >bundle.tar.gz <<'BELT_PACKAGE'
{encoded}
BELT_PACKAGE
printf '%s  bundle.tar.gz\\n' {digest} | sha256sum -c >/dev/null
tar -xzf bundle.tar.gz
rm bundle.tar.gz
openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in local.manifest -sigfile local.manifest.sig >/dev/null
grep -Fqx "$(sha256sum install.sh | awk '{{print $1}}')  install.sh" local.manifest
sh ./install.sh check "$stage"
trap - EXIT
"""


def reverse_ready(row):
    """Probe the registered, distinct loopback ports without following redirects."""
    luci, ssh = int(row["entry_port"]), int(row["ssh_entry_port"])
    if luci == ssh or not all(1024 <= port <= 65535 for port in (luci, ssh)):
        return False
    connection = http.client.HTTPConnection("127.0.0.1", luci, timeout=2)
    try:
        connection.request("GET", "/cgi-bin/luci/")
        if connection.getresponse().status not in {200, 301, 302, 303, 307, 308, 401, 403}:
            return False
        with socket.create_connection(("127.0.0.1", ssh), timeout=2) as channel:
            with channel.makefile("rb") as stream:
                return stream.readline(256).startswith(b"SSH-2.0-")
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()
