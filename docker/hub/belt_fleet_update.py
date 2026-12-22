"""Router Orchestrator-specific operations for the existing RouterUpdateManager queue."""
import base64
from collections import OrderedDict
from functools import lru_cache
import hashlib
import http.client
import io
import json
from pathlib import Path
import shlex
import socket
import subprocess
import time
import threading
import tarfile

from belt_release import trust_pin, release_key, parse, verify, verify_asset

COMMAND = "belt-signed"
STAGE_LIMIT = 2 * 1024**2
ROUTER_TOOLS = "uci ubus jsonfilter openssl curl sha256sum readlink tar base64 df awk"


def session_source():
    here = Path(__file__).resolve().parent
    path = here / "session.sh"
    if not path.exists():
        path = here.parents[1] / "scripts/belt-agent/session.sh"
    source = path.read_text(encoding="utf-8")
    if "ro_session_select() {" not in source or "ro_session_exec() {" not in source:
        raise ValueError("Invalid Fleet session helper")
    return source


@lru_cache(maxsize=8)
def cached_offer(raw, signature, key, key_inode, key_mtime, minimum, previous, pin):
    return verify(raw, signature, key, minimum=minimum, previous_digest=previous, expected_key=pin)


def small(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Oversized update metadata: {path.name}")
    return data


def offer(state, *, with_agent=False, with_proof=False):
    pointer = state / "belt-release-current"
    slot = None
    if pointer.exists():
        slot = small(pointer, 20).decode().strip()
        if not slot.isascii() or not slot.isdecimal() or not 1 <= int(slot) <= 999999999:
            raise ValueError("Invalid Router Orchestrator release slot")
        stage = state / "belt-release-cache" / ("belt-" + str(int(slot)))
    else:
        stage = state / "belt-release"
    raw = small(stage / "belt-release.json", 16384)
    signature = small(stage / "belt-release.json.sig", 64)
    marker = state / "belt-hub-release.json"
    previous = json.loads(small(marker, 1024)) if marker.exists() else {}
    sequence = parse(raw)["sequence"]
    if slot is not None and sequence != int(slot):
        raise ValueError("Signed catalogue sequence differs from the active slot")
    key = release_key(state, sequence)
    identity = key.stat()
    if with_agent:
        data = verify(raw, signature, key, minimum=previous.get("sequence", 0),
                      previous_digest=previous.get("sha256"))
    else:
        data = cached_offer(raw, signature, key, identity.st_ino, identity.st_mtime_ns,
                            previous.get("sequence", 0), previous.get("sha256"), trust_pin(sequence))

    if not with_agent:
        if with_proof:
            return {"catalog": base64.b64encode(raw).decode(), "signature": base64.b64encode(signature).decode()}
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
        raise ValueError("Install the operator-verified Router Orchestrator SSH known_hosts first")
    return [("StrictHostKeyChecking=yes" if item == "StrictHostKeyChecking=no" else
             "UserKnownHostsFile=" + str(path) if item == "UserKnownHostsFile=/dev/null" else item)
            for item in args]


def bundle_flash_kib(package):
    # This executes only after the signed archive digest has been verified.
    # Bound expansion independently before staging on a small OpenWrt overlay.
    seen, extracted = set(), 0
    with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as archive:
        for entry in archive:
            parts = entry.name.split("/")
            if not entry.isfile() or any(part in {"", ".", ".."} for part in parts) or entry.name in seen:
                raise ValueError("Unsafe member in the signed agent archive")
            seen.add(entry.name)
            extracted += entry.size
            if len(seen) > 128 or extracted > 8 * 1024**2:
                raise ValueError("Signed agent archive expands beyond the staging limit")
    if not {"install.sh", "local.manifest", "local.manifest.sig",
            "router-update.manifest", "router-update.manifest.sig", "recovery.sh"}.issubset(seen):
        raise ValueError("Incomplete signed agent archive")
    return (len(package) + extracted * 2 + 1023) // 1024 + 4096


def identity_guard(row):
    identity = hashlib.sha256("\0".join(str(row[key]) for key in ("id", "vless_uuid", "ssh_vless_uuid")).encode()).hexdigest()
    return rf"""
actual=$(printf '%s\000%s\000%s' "$(uci -q get owrtremote.main.router_id)" \
    "$(uci -q get owrtremote.main.vless_uuid)" "$(uci -q get owrtremote.main.ssh_vless_uuid)" | sha256sum)
[ "${{actual%% *}}" = {identity} ] || {{ echo 'Wrong device on pinned reverse SSH port'; exit 1; }}
"""


def prepare_script(row, task_id, data, package, *, keep_stage=True):
    if any(ch not in "0123456789abcdef-" for ch in task_id):
        raise ValueError("Invalid task identity")
    stage = "/root/.belt-update-" + task_id
    digest = data["assets"]["belt-agent.tar.gz"]["sha256"]
    required = bundle_flash_kib(package)
    encoded = base64.b64encode(package).decode("ascii")
    encoded = "\n".join(encoded[i:i + 76] for i in range(0, len(encoded), 76))
    return stage, f"""set -eu
umask 077
for tool in {ROUTER_TOOLS}; do
    command -v "$tool" >/dev/null || {{ echo "Required tool missing: $tool"; exit 1; }}
done
{session_source()}
ro_session_select || {{ echo "Required session backend missing"; exit 1; }}
key=/etc/owrt-remote/belt-agent-public-key.pem
[ -f "$key" ] && [ ! -L "$key" ] || {{ echo 'Router Orchestrator public key needs trusted enrollment'; exit 1; }}
{identity_guard(row)}
stage={shlex.quote(stage)}
flash="$(df -Pk /root | awk 'END {{print $4}}')"
case "$flash" in ''|*[!0-9]*) echo 'Cannot determine persistent Flash capacity'; exit 1 ;; esac
[ "$flash" -ge {required} ] || {{ echo 'Insufficient Flash before staging the Router Orchestrator bundle'; exit 1; }}
awk '/^MemAvailable:/ && $2 >= 16384 {{ok=1}} END {{exit !ok}}' /proc/meminfo ||
    {{ echo 'Insufficient RAM before staging the Router Orchestrator bundle'; exit 1; }}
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
{"trap - EXIT" if keep_stage else ""}
"""


def audit_script(row, *, sequence=None):
    pin = trust_pin(sequence) if sequence is not None else ""
    identity = hashlib.sha256("\0".join(str(row[key]) for key in ("id", "vless_uuid", "ssh_vless_uuid")).encode()).hexdigest()
    return rf"""
{session_source()}
printf 'tools='
ro_session_select || printf 'setsid '
for tool in {ROUTER_TOOLS}; do
    command -v "$tool" >/dev/null || printf '%s ' "$tool"
done
printf '\n'
printf 'release='; sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" /etc/openwrt_release
printf 'abi='; sed -n "s/^DISTRIB_ARCH='\([^']*\)'$/\1/p" /etc/openwrt_release
printf 'machine='; uname -m
printf 'flash='; df -Pk /root | awk 'END {{print $4}}'
printf 'ram='; awk '/^MemAvailable:/ {{print $2}}' /proc/meminfo
printf 'agent='; cat /usr/share/owrt-remote/belt-agent-build 2>/dev/null ||
    cat /usr/share/owrt-remote/panel-version 2>/dev/null || echo unknown
if command -v uci >/dev/null && command -v sha256sum >/dev/null; then
    actual=$(printf '%s\000%s\000%s' "$(uci -q get owrtremote.main.router_id)" \
        "$(uci -q get owrtremote.main.vless_uuid)" "$(uci -q get owrtremote.main.ssh_vless_uuid)" | sha256sum)
    if [ "${{actual%% *}}" = {identity} ]; then
        echo identity=matched
        printf 'transport='; uci -q get owrtremote.main.vps_transport || echo tcp
        bin="$(uci -q get owrtremote.main.xray_bin || echo /usr/bin/xray)"
        if [ ! -x "$bin" ]; then
            bin="$(command -v xray || command -v xray-core || true)"
        fi
        if [ -x "$bin" ]; then
            "$bin" version 2>&1 | sed -nE 's/^Xray[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+)([[:space:]].*)?$/xray=\1/p' | sed -n '1p'
        fi
    fi
fi
key=/etc/owrt-remote/belt-agent-public-key.pem
if [ -f "$key" ] && [ ! -L "$key" ]; then
    if [ -z {shlex.quote(pin)} ]; then
        echo key=unverified
    elif [ "$(openssl pkey -pubin -in "$key" -outform DER 2>/dev/null | sha256sum | awk '{{print $1}}')" = {shlex.quote(pin)} ]; then
        echo key=trusted
    else
        echo key=unexpected
    fi
else
    echo key=missing
fi
if [ -e /etc/owrt-remote/belt-pending-stage ] || [ -d /tmp/owrt-remote-panel-update/lock ] ||
    [ -d /tmp/owrt-remote-control/worker-lock ]; then echo busy=yes; fi
"""


def _loopback_ports(row):
    ports = int(row["entry_port"]), int(row["ssh_entry_port"])
    if ports[0] == ports[1] or not all(1024 <= p <= 65535 for p in ports):
        raise ValueError("Некорректная пара reverse-портов")
    return ports


def _luci(port, timeout):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        connection.request("GET", "/cgi-bin/luci/")
        return connection.getresponse().status in {200, 301, 302, 303, 307, 308, 401, 403}
    finally:
        connection.close()


def _banner(port, timeout, report):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as channel:
        report["TCP SSH"] = "OK"
        with channel.makefile("rb") as stream:
            return stream.readline(256).startswith(b"SSH-2.0-")


def _probe(check, deadline):
    last = "таймаут"
    for limit in (2.0, 4.0):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            return "OK" if check(min(limit, remaining)) else "неожиданный ответ протокола"
        except (TimeoutError, ConnectionError, http.client.RemoteDisconnected) as exc:
            last = "таймаут" if isinstance(exc, TimeoutError) else "соединение недоступно"
        except (OSError, http.client.HTTPException):
            return "ошибка канала"
    return last


def reverse_ready(row):
    try:
        luci, ssh = _loopback_ports(row)
    except (TypeError, ValueError):
        return False
    deadline = time.monotonic() + 7
    return (_probe(lambda timeout: _luci(luci, timeout), deadline) == "OK"
            and _probe(lambda timeout: _banner(ssh, timeout, {}), deadline) == "OK")


class ReverseObservations:
    """Bounded, in-memory observations requested by the existing heartbeat."""

    interval = 30
    limit = 512
    workers = 4

    def __init__(self):
        self.lock = threading.Lock()
        self.samples = OrderedDict()
        self.pending = set()

    def observe(self, row):
        try:
            luci, ssh = _loopback_ports(row)
        except (KeyError, TypeError, ValueError):
            return None
        key = (row["id"], row["vless_uuid"], row["ssh_vless_uuid"], luci, ssh)
        with self.lock:
            sample = self.samples.get(key)
            age = int(time.monotonic() - sample[0]) if sample else 0
            if (not sample or age >= self.interval) and key not in self.pending and len(self.pending) < self.workers:
                self.pending.add(key)
                try:
                    threading.Thread(target=self._refresh, args=(key, luci, ssh), daemon=True).start()
                except RuntimeError:
                    self.pending.discard(key)
            if sample:
                self.samples.move_to_end(key)
                return {**sample[1], "age": age}
        return None

    def _refresh(self, key, luci, ssh):
        try:
            # Give each protocol its own budget. A LuCI timeout cannot skip SSH.
            luci_result = _probe(lambda t: _luci(luci, t), time.monotonic() + 2)
            ssh_result = _probe(lambda t: _banner(ssh, t, {}), time.monotonic() + 2)
            sample = {"checked_at": int(time.time()),
                      "luci": "available" if luci_result == "OK" else "failed",
                      "ssh": "available" if ssh_result == "OK" else "failed"}
            with self.lock:
                self.samples[key] = (time.monotonic(), sample)
                self.samples.move_to_end(key)
                if len(self.samples) > self.limit:
                    self.samples.popitem(last=False)
        finally:
            with self.lock:
                self.pending.discard(key)


def channel_diagnostics(row, state):
    """Read-only Owner diagnostic. Never use a default or unverified host key."""
    luci, ssh = _loopback_ports(row)
    report = {"LuCI": _probe(lambda t: _luci(luci, t), time.monotonic() + 6),
              "TCP SSH": "нет соединения", "SSH banner": "не проверен",
              "Key exchange": "не проверен", "Host key": "не проверен", "Аутентификация": "не проверена"}
    report["SSH banner"] = _probe(lambda t: _banner(ssh, t, report), time.monotonic() + 6)
    if report["SSH banner"] != "OK":
        return report
    try:
        args = strict_ssh(["ssh", "-F", "/dev/null", "-vv", "-T", "-o", "BatchMode=yes",
                           "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                           "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
                           "-o", "ConnectTimeout=4", "-p", str(ssh), "root@127.0.0.1", "true"], state)
    except ValueError:
        report["Host key"] = "требуется проверенный файл known_hosts"
        return report
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, timeout=7, check=False)
    except (OSError, subprocess.TimeoutExpired):
        report["Key exchange"] = "проверка не завершилась"
        return report
    trace = result.stderr.lower()
    if b"server host key:" not in trace:
        report["Key exchange"] = "согласование не завершилось"
        return report
    report["Key exchange"] = "OK"
    if b"is known and matches the" not in trace:
        report["Host key"] = "ключ неизвестен или изменился"
        return report
    report["Host key"] = "OK"
    report["Аутентификация"] = ("OK" if result.returncode == 0 else
                                 "нет входа штатным ключом HUB; пароль в диагностике не запрашивается")
    return report


def enrollment_keys(values):
    """Parse only public host keys from the locally authenticated SSH endpoint."""
    import re
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    if not isinstance(values, list) or not 1 <= len(values) <= 4:
        raise ValueError("Требуется открытый SSH host key устройства")
    keys = []
    for value in values:
        if not isinstance(value, str) or not re.fullmatch(
                r"(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) [A-Za-z0-9+/=]{32,1400}", value):
            raise ValueError("Недопустимый SSH host key")
        parsed = serialization.load_ssh_public_key(value.encode())
        if isinstance(parsed, rsa.RSAPublicKey) and parsed.key_size < 2048:
            raise ValueError("Ключ RSA слишком короткий")
        if value not in keys:
            keys.append(value)
    return keys


def enrolled_ssh_ready(row, state, keys):
    """Prove possession through the assigned reverse port. Never alter known_hosts."""
    import tempfile
    _, port = _loopback_ports(row)
    entry = f"[127.0.0.1]:{port}"
    pin = state / "belt-known_hosts"
    if pin.exists() or pin.is_symlink():
        strict_ssh([], state)
        lookup = subprocess.run(["ssh-keygen", "-F", entry, "-f", pin], capture_output=True, timeout=3)
        if lookup.returncode not in {0, 1} or lookup.stderr:
            return False
        if lookup.returncode == 0:
            existing = [line.split() for line in lookup.stdout.decode().splitlines() if not line.startswith("#")]
            if any(not parts or parts[0].startswith("@") for parts in existing):
                return False
            keys = [key for key in keys if any(parts[1:3] == key.split() for parts in existing)]
    if not keys:
        return False
    algorithms = [k.split()[0] for k in keys]
    with tempfile.NamedTemporaryFile(mode="w") as trusted:
        for key in keys:
            trusted.write(entry + " " + key + "\n")
        trusted.flush()
        args = ["ssh", "-F", "/dev/null", "-vv", "-T", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
                "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UpdateHostKeys=no",
                "-o", "UserKnownHostsFile=" + trusted.name, "-o", "ConnectTimeout=3",
                "-o", "HostKeyAlgorithms=" + ",".join(algorithms).replace("ssh-rsa", "rsa-sha2-512,rsa-sha2-256"),
                "-p", str(port), "root@127.0.0.1", "true"]
        try:
            result = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return False
    trace = result.stderr.lower()
    # Userauth service is entered only after verifying the KEX signature.
    return (b"is known and matches the" in trace and
            (result.returncode == 0 or b"authentications that can continue:" in trace))
