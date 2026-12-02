#!/usr/bin/env python3
"""Build a separate Belt v126-r10 package without replacing upstream trust."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "scripts/belt-agent"
BELT_BASE = "7ff2cf43e2b400f1858d33a497110e2e161b4294"


def replace(source, old, new, count=1):
    if source.count(old) != count:
        raise ValueError(f"Unexpected v126 source at {old[:80]!r}")
    return source.replace(old, new)


def agent_source(source):
    legacy = subprocess.check_output(
        ["git", "show", f"{BELT_BASE}:files/usr/sbin/owrt-remote"], cwd=ROOT, text=True)
    logs = legacy[legacy.index("log_post_json_bounded()"):legacy.index("heartbeat_base_from_endpoint()")]
    # Use the existing authenticated log path, with the old collector and spool.
    logs = replace(logs, 'base="$(heartbeat_base_from_endpoint "$endpoint")"',
                   'base="$(heartbeat_base_from_endpoint "$endpoint")"\n\t\tcase "$base" in https://*) ;; *) continue ;; esac')
    source = replace(source, "render_client_config() (",
                     (ASSETS / "profile.sh").read_text() + "\n" + logs + "\nrender_client_config() (")
    start = source.index("\tlocal transport_security transport_tls\n", source.index("render_client_config() ("))
    end = source.index("\tlocal wan_sockopt", start)
    source = source[:start] + ('\tlocal transport_security transport_tls belt_network\n'
                              '\tbelt_stream_settings || die "unsupported or unverified Belt transport"\n') + source[end:]
    source = replace(source, '"network": "tcp",\n        "security": "$transport_security"',
                     '"network": "$belt_network",\n        "security": "$transport_security"', 2)
    for service in ("admin", "ssh"):
        rule = f',\n        "finalRules": [{{"action": "allow", "network": "tcp", "port": ${service}_port}}]'
        source = replace(source, rule, f'$([ "$transport_security" = none ] || printf \''
                         f', "finalRules": [{{"action":"allow","network":"tcp","port":%s}}]\' "${service}_port")')
    source = replace(source, '\theartbeat-diagnostics)\n', '\tlogs-sync)\n\t\tsync_global_logs\n\t\t;;\n\theartbeat-diagnostics)\n')
    source = replace(source, '  "transport_security": $(json_string "$(uci_get transport_security tls)"),\n'
                             '  "tls_server_name": $(json_string "$(uci_get tls_server_name "$(uci_get vps_host \'\')")"),',
                     '  "belt_applied_profile": $(belt_applied_profile || printf null),')
    source = replace(source, '\tif "$xray_bin" help 2>/dev/null | grep -q \'run\'; then\n\t\texec',
                     '''\tumask 077
\tlocal stamp
\tstamp="$(xray_runtime_dir)/belt-applied"
\tprintf '%s %s\\n' "$$" "$(sha256sum "$xray_config" | awk '{print $1}')" >"$stamp.$$" &&
\t\tmv -f "$stamp.$$" "$stamp" || return 1
\tif "$xray_bin" help 2>/dev/null | grep -q 'run'; then
\t\texec''')
    source = replace(source, '\t[ "${OWRT_REMOTE_SERVICE_LOG:-0}" = 1 ] || printf',
                     '\tif [ "${OWRT_REMOTE_SERVICE_LOG:-0}" = 1 ]; then logger -t owrt-remote -- "$*"; return; fi\n\tprintf')
    source = replace(source, '\tensure_xray_available_with_retry || die "cannot prepare Xray for tunnel"',
                     '\t[ -x "$(xray_bin_path)" ] || die "installed Xray is missing"')
    source = replace(source, '\txray_control_dispatch "$response" || log',
                     '\t[ -f /tmp/owrt-remote-panel-update/lock/belt-awaiting ] || xray_control_dispatch "$response" || log')
    return source


def control_source(source):
    # The stock host-control probe requires timeout, which the Netis image
    # does not ship. Run the existing HTTPS heartbeat with its own deadline.
    return replace(source,
        "    timeout 12 /usr/sbin/owrt-remote heartbeat host-control-check >/dev/null 2>&1",
        """    (
        /usr/sbin/owrt-remote heartbeat host-control-check >/dev/null 2>&1 &
        child=$!
        ( sleep 12 &
          timer=$!
          trap 'kill "$timer" 2>/dev/null || true; exit 0' TERM
          wait "$timer"
          kill -TERM "$child" 2>/dev/null || true
        ) &
        guard=$!
        trap 'kill -TERM "$child" "$guard" 2>/dev/null || true; wait "$child" "$guard" 2>/dev/null || true; exit 1' HUP INT TERM
        rc=0
        wait "$child" || rc=$?
        kill "$guard" 2>/dev/null || true
        wait "$guard" 2>/dev/null || true
        exit "$rc"
    )""")


def inventory():
    spec = importlib.util.spec_from_file_location("router_inventory", ROOT / "scripts/router-update-manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.FILES


def sign(key, path):
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin",
                    "-in", str(path), "-out", str(path) + ".sig"], check=True)


def build(output, key):
    public = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"])
    kind = subprocess.check_output(["openssl", "pkey", "-pubin", "-noout", "-text_pub"], input=public)
    if not kind.startswith(b"ED25519 Public-Key:"):
        raise ValueError("Belt agent requires a separate Ed25519 key")
    if public == (ROOT / "files/etc/owrt-remote/panel-update-public-key.pem").read_bytes().replace(b"\r\n", b"\n"):
        raise ValueError("Upstream agent signing key is not valid for Belt")
    with tempfile.TemporaryDirectory(prefix=".belt-agent-", dir=output.parent) as temp:
        stage = Path(temp) / "bundle"
        stage.mkdir(mode=0o700)
        manifest = ["OWRT_ROUTER_UPDATE 1", "version 126", "release 10"]
        for name, mode in inventory().items():
            data = (ROOT / "files" / name).read_bytes()
            if name == "usr/sbin/owrt-remote":
                data = agent_source(data.decode()).encode()
            if name == "usr/lib/owrt-remote/control.sh":
                data = control_source(data.decode()).encode()
            if name == "www/cgi-bin/owrt-remote":
                data = b"\n".join(line for line in data.split(b"\n")
                                  if b'class="routerNavItem routerDonate"' not in line
                                  and b't.me/+LZDsQJhUfcNhYWEy' not in line)
            path = stage / "files" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            manifest.append(f"{hashlib.sha256(data).hexdigest()} {mode} {name}")
        inventory_file = stage / "router-update.manifest"
        inventory_file.write_text("\n".join(manifest) + "\n")
        install = stage / "install.sh"
        install.write_text(install_source())
        for path in (install, stage / "files/usr/sbin/owrt-remote"):
            subprocess.run(["sh", "-n", str(path)], check=True)
        outer = stage / "local.manifest"
        outer.write_text("OWRT_LOCAL_ROUTER_V126 1\n" + "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in (install, inventory_file)))
        for path in (inventory_file, outer):
            sign(key, path)
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)


def install_source():
    source = (ROOT / "scripts/router-v126-local.sh").read_text()
    source = replace(source, "/panel-update-public-key.pem", "/belt-agent-public-key.pem")
    source = replace(source, "local-v126-r", "belt-v126-r")
    source = replace(source, 'rm -f "$lock/pid";rmdir', 'rm -f "$lock/pid" "$lock/approve" "$lock/heartbeat.json" "$lock/belt-awaiting";rmdir')
    hooks = (ASSETS / "pilot.sh").read_text()
    source = replace(source, "if [ -f \"$backup/pending\" ];then", hooks + '\nif [ -f "$backup/pending" ];then')
    source = replace(source, '            [ "$(uci -q get owrtremote.main.transport_security || echo tls)" = tls ] || die \'apply the TLS config from Hub first\'',
                     '            pilot_preflight')
    source = replace(source, '    sync\n    [ "$was_running" = 0 ] || "$service" restart',
                     '    [ -n "$ROOT" ] || pilot_restore\n    sync\n    [ "$was_running" = 0 ] || "$service" restart')
    source = replace(source, '        printf \'%s\\n\' "$was_running" >"$backup/running"',
                     '        [ -n "$ROOT" ] || pilot_backup\n        printf \'%s\\n\' "$was_running" >"$backup/running"')
    return replace(source, "        matches || die 'installed files differ'",
                   '        [ -n "$ROOT" ] || pilot_confirm\n        matches || die \'installed files differ\'')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    build(args.output.absolute(), args.key.absolute())
