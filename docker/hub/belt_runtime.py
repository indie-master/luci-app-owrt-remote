"""Compatibility with the existing Belt host adapter and reverse configuration."""
import json
import os
from pathlib import Path
import socket

MAX_MESSAGE = 2 * 1024 * 1024


def adapter(operation):
    if operation not in {"health", "xray.status", "xray.current", "xray.restart"}:
        raise ValueError("Unsupported host operation")
    if os.environ.get("OWRT_REMOTE_XRAY_CONTROL_BACKEND") != "host_adapter":
        raise RuntimeError("The Belt Host Adapter is required for server Xray operations")
    endpoint = os.environ.get("OWRT_REMOTE_HOST_ADAPTER_SOCKET", "/run/router-orchestrator/control.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(90)
        channel.connect(endpoint)
        channel.sendall(json.dumps({"op": operation}).encode() + b"\n")
        with channel.makefile("rb") as stream:
            response = stream.readline(MAX_MESSAGE + 1)
    if not response.endswith(b"\n") or len(response) > MAX_MESSAGE:
        raise RuntimeError("Incomplete Host Adapter response")
    result = json.loads(response)
    if not isinstance(result, dict) or result.get("ok") is not True:
        detail = result.get("error", "") if isinstance(result, dict) else ""
        raise RuntimeError("Host Adapter rejected the request: " + str(detail)[:180])
    return result


def verify_reverse(config, rows):
    inbounds = {}
    for inbound in config["inbounds"]:
        tag = inbound["tag"]
        if tag in inbounds:
            raise RuntimeError("Duplicate Xray inbound")
        inbounds[tag] = inbound
    clients = {}
    for tag in ("owrt-remote-wss", "owrt-remote-vless"):
        pool = {}
        for client in inbounds[tag]["settings"]["clients"]:
            email = client["email"]
            if email in pool:
                raise RuntimeError("Duplicate Xray client")
            pool[email] = client
        clients[tag] = pool
    rules = config["routing"]["rules"]
    count = 0
    for row in rows:
        router = dict(row)
        if not router["entry_port"] and not router["ssh_entry_port"]:
            continue
        rid = router["id"]
        transport = router.get("vps_transport")
        selected = {"ws": "owrt-remote-wss", "tcp": "owrt-remote-vless"}.get(transport)
        if not selected:
            raise RuntimeError(f"Unverified Belt transport for {rid}")
        for portal, port, uuid, suffix, field in (
            ("entry", router["entry_port"], router["vless_uuid"], "", "reverse_tag"),
            ("ssh", router["ssh_entry_port"], router["ssh_vless_uuid"], "-ssh", "ssh_reverse_tag"),
        ):
            tag = f"{portal}-{rid}"
            email = f"{rid}{suffix}@owrt-remote"
            reverse = router[field]
            inbound = inbounds.get(tag, {})
            client = clients[selected].get(email)
            if (not port or not uuid or not reverse or not client or
                any(item["id"] != uuid or item.get("reverse", {}).get("tag") != reverse
                    for pool in clients.values() if (item := pool.get(email))) or
                inbound.get("listen") != "127.0.0.1" or inbound.get("port") != port or
                inbound.get("protocol") != "tunnel" or
                not any(tag in rule.get("inboundTag", []) and rule.get("outboundTag") == reverse
                        for rule in rules)):
                raise RuntimeError(f"Belt reverse mapping differs for {rid} ({portal})")
        count += 1
    return count


def verify_unassigned_reverse(config, row):
    router_id = row["id"]
    references = {
        f"entry-{router_id}", f"ssh-{router_id}", f"tachyon-{router_id}",
        f"{router_id}@owrt-remote", f"{router_id}-ssh@owrt-remote",
        row["reverse_tag"], row["ssh_reverse_tag"],
    } - {"", None}
    identities = {row["vless_uuid"].lower(), row["ssh_vless_uuid"].lower()} - {""}
    ports = {row["entry_port"], row["ssh_entry_port"], row["tachyon_entry_port"]} - {0, None}

    def values(value):
        if isinstance(value, dict):
            for item in value.values():
                yield from values(item)
        elif isinstance(value, list):
            for item in value:
                yield from values(item)
        elif isinstance(value, str):
            yield value

    if (not isinstance(config, dict) or not all(isinstance(config.get(key), list) for key in ("inbounds", "outbounds"))
            or not isinstance(config.get("routing"), dict) or not isinstance(config["routing"].get("rules"), list)):
        raise ValueError("Host Adapter не подтвердил полную конфигурацию Xray")
    if any(value in references or value.lower() in identities for value in values(config)):
        raise ValueError("Карточка связана с клиентом, тегом или маршрутом действующего Xray")
    for inbound in config["inbounds"]:
        if not isinstance(inbound, dict):
            raise ValueError("Host Adapter не подтвердил структуру слушателей Xray")
        spec = inbound.get("port")
        if spec is None:  # Unix sockets do not claim a TCP or UDP port.
            continue
        for item in str(spec).split(","):
            first, _, last = item.strip().partition("-")
            if not first.isascii() or not first.isdecimal() or (last and (not last.isascii() or not last.isdecimal())):
                raise ValueError("Host Adapter не подтвердил диапазон портов Xray")
            if any(int(first) <= port <= int(last or first) for port in ports):
                raise ValueError("Один из reverse-портов карточки занят слушателем действующего Xray")


def restart(rows, state):
    if os.path.lexists(Path(state) / ".xray-maintenance-hold"):
        raise RuntimeError("Xray maintenance HOLD is active")
    verify_reverse(adapter("xray.current")["config"], rows)
    # The host service verifies the HOLD and its approved restart policy again.
    return adapter("xray.restart")


def reverse_status(config, row):
    """Expose the verified mapping without returning client IDs or server keys."""
    verify_reverse(config, [row])
    inbounds = {item["tag"]: item for item in config["inbounds"]}
    transport = row["vps_transport"]
    ingress = inbounds["owrt-remote-wss" if transport == "ws" else "owrt-remote-vless"]
    stream = ingress.get("streamSettings", {})
    return {
        "transport": stream.get("network") or "tcp",
        "listener_port": ingress["port"],
        "listener_security": stream.get("security") or "none",
        "ws_path": stream.get("wsSettings", {}).get("path") if transport == "ws" else None,
        "luci_reverse_port": row["entry_port"],
        "ssh_reverse_port": row["ssh_entry_port"],
        "vless_identities_match": True,
    }


def terminal_argv():
    return [
        "ssh", "-tt", "-i", "/opt/owrt-remote/.host-terminal-key",
        "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes",
        "-o", "UserKnownHostsFile=/opt/owrt-remote/.host-terminal-known",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ServerAliveInterval=15",
        "-o", "ConnectTimeout=5", "roterm@127.0.0.1",
    ]
