#!/usr/bin/env python3
"""Loopback HTTPS-ingress backend for assigned reverse-channel reachability."""

from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib import import_module
import json
import os
import re
import sqlite3
import time
from urllib.parse import quote

hub = import_module("owrt-remote-hub")
CHECK = "/api/transport-health/v1/check"
MAX_BODY = 1024


def read_router(router_id, authorization):
    # mode=ro prevents creating an empty hub.db when the stack has not initialized.
    uri = "file:" + quote(str(hub.DB_PATH), safe="/") + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("begin")
        if not hub.transport_identity(conn, router_id, authorization)[0]:
            raise PermissionError
        row = hub.get_active_router(conn, router_id)
        return json.loads(row["transport_active_ref"] or "null")


class Verifier:
    def __init__(self):
        self.next_check = {}

    def transaction(self, payload, authorization):
        router_id = payload.get("id")
        if not isinstance(router_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", router_id):
            raise ValueError
        try:
            read_router(router_id, authorization)
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorname", "") != "SQLITE_READONLY_ROLLBACK":
                raise
            # The scoped writer can recover a hot SQLite journal after a crash.
        result = hub.unified_xray_request("transport.offline", payload=dict(payload, authorization=authorization))
        return 200, result

    def check(self, payload, authorization):
        if not isinstance(payload, dict) or set(payload) != {"id", "profile"}:
            raise ValueError
        router_id, profile = payload["id"], payload["profile"]
        if not isinstance(router_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", router_id):
            raise ValueError
        hub.transport_target(profile)
        if read_router(router_id, authorization) != profile:
            raise ValueError

        now = time.monotonic()
        self.next_check = {key: deadline for key, deadline in self.next_check.items() if deadline > now}
        if router_id in self.next_check or len(self.next_check) >= 512:
            return 429, {"ok": False}
        self.next_check[router_id] = now + 5

        def portals():
            ports = hub.unified_xray_request("transport.health_portals", router_id=router_id, profile=profile)["ports"]
            if (not isinstance(ports, list) or len(ports) != 2 or ports[0] == ports[1] or
                    any(type(port) is not int or not 1024 <= port <= 65535 for port in ports)):
                raise ValueError
            return ports

        ports = portals()
        latency = hub.probe_transport_channels(ports)
        if portals() != ports or read_router(router_id, authorization) != profile:
            raise ValueError
        result = {"ok": True, "reachable": latency is not None}
        if latency is not None:
            result["latency_ms"] = latency
        return 200, result


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def log_message(self, _format, *_args):
        pass

    def reply(self, status, response):
        body = json.dumps(response).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"ok": True})
        else:
            self.reply(404, {"ok": False})

    def do_POST(self):
        if self.path != CHECK:
            self.reply(404, {"ok": False})
            return
        try:
            length = self.headers.get_all("Content-Length")
            auth = self.headers.get_all("Authorization")
            if self.headers.get_all("X-Forwarded-Proto") != ["https"] or not auth or len(auth) != 1:
                raise PermissionError
            if (not length or len(length) != 1 or not re.fullmatch(r"[1-9][0-9]{0,3}", length[0])
                    or int(length[0]) > MAX_BODY or "Transfer-Encoding" in self.headers):
                raise ValueError
            raw = self.rfile.read(int(length[0]))
            if len(raw) != int(length[0]):
                raise ValueError
            payload = json.loads(raw, object_pairs_hook=unique_fields)
            if isinstance(payload, dict) and "operation" in payload:
                if "authorization" in payload:
                    raise ValueError
                status, result = self.server.verifier.transaction(payload, auth[0])
            else:
                status, result = self.server.verifier.check(payload, auth[0])
        except PermissionError:
            status, result = 403, {"ok": False}
        except (ValueError, TypeError, KeyError, RecursionError, RuntimeError, OSError, sqlite3.Error):
            status, result = 409, {"ok": False}
        self.reply(status, result)


def main():
    port = int(os.environ["OWRT_REMOTE_VERIFIER_PORT"])
    if not 1024 <= port <= 65535 or not hub.unified_xray_enabled():
        raise SystemExit("Verifier requires the unified stack and an unprivileged port")
    with HTTPServer(("127.0.0.1", port), Handler) as server:
        server.verifier = Verifier()
        server.serve_forever()


if __name__ == "__main__":
    main()
