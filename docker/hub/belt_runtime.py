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
