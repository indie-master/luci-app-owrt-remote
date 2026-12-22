#!/usr/bin/env python3
"""Build a separate Router Orchestrator v126-r10 package without replacing upstream trust."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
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
    # Keep upstream signed files byte-identical. Apply the reviewed optional
    # exact-cache parameters only when building the Router Orchestrator agent.
    with tempfile.TemporaryDirectory() as work:
        agent = Path(work) / "files/usr/sbin/owrt-remote"
        agent.parent.mkdir(parents=True)
        agent.write_text(source)
        if subprocess.run(["git", "apply", str(ASSETS / "xray-cache.patch")], cwd=work, capture_output=True).returncode:
            raise ValueError("Unexpected upstream Xray cache implementation")
        source = agent.read_text()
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
                              '\tbelt_stream_settings || die "unsupported or unverified Router Orchestrator transport"\n') + source[end:]
    source = replace(source, '"network": "tcp",\n        "security": "$transport_security"',
                     '"network": "$belt_network",\n        "security": "$transport_security"', 2)
    for service in ("admin", "ssh"):
        rule = f',\n        "finalRules": [{{"action": "allow", "network": "tcp", "port": ${service}_port}}]'
        source = replace(source, rule, f'$([ "$transport_security" = none ] || printf \''
                         f', "finalRules": [{{"action":"allow","network":"tcp","port":%s}}]\' "${service}_port")')
    source = replace(source, '\theartbeat-diagnostics)\n', '\tlogs-sync)\n\t\tsync_global_logs\n\t\t;;\n\theartbeat-diagnostics)\n')
    source = replace(source, '  "transport_security": $(json_string "$(uci_get transport_security tls)"),\n'
                             '  "tls_server_name": $(json_string "$(uci_get tls_server_name "$(uci_get vps_host \'\')")"),',
                     '  "belt_applied_profile": $(belt_applied_profile || printf null),\n  "belt_agent_build": $(json_string "$(cat /usr/share/owrt-remote/belt-agent-build 2>/dev/null || true)"),')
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
    source = replace(source, 'run_xray() {', (ASSETS / "boot.sh").read_text() + "\n" + (ASSETS / "fresh-stage.sh").read_text() + "\nrun_xray() {")
    source = replace(source, '\ncase "$cmd" in\n', """
case "$cmd" in
    belt-fresh-stage) belt_fresh_stage "$1" ;;
    belt-boot-remember) belt_boot_profile remember "$1" "$2" ;;
    belt-boot-cache-dir) belt_cache_store ;;
    belt-fresh-check) belt_boot_prepare fresh-check "$1" ;;
    belt-boot-fresh) belt_boot_prepare fresh "$1" ;;
    belt-boot-plan) belt_boot_prepare check ;;
    ro-transaction-capacity) belt_boot_resources transaction 16384 0 0 /etc ;;
    belt-boot-check) belt_boot_prepare verify ;;
    belt-boot-seal) belt_boot_prepare seal ;;
    belt-boot-restore) belt_boot_ready restore ;;
    belt-recovery-core) belt_recovery_core ;;
""")
    source = replace(source, '\tensure_xray_available >&2 || return 1',
                     '\tbelt_boot_ready trial >&2 || return 1')
    start = source.index('\twait_for_selected_wan || return 1\n', source.index('run_xray() {'))
    end = source.index('\t[ -n "$xray_config" ]', start)
    source = source[:start] + """    if [ -f /tmp/owrt-remote-panel-update/lock/belt-trial ]; then
        belt_boot_ready trial || die "trial Xray identity differs"
        xray_config="$(uci_get xray_config /etc/xray/owrt-remote-client.json)"
        validate_xray_config "$xray_config" || return 1
    else
        local delay=5
        while truthy "$(uci_get enabled 0)" && ! xray_control_stopped; do
            if belt_boot_ready restore && wait_for_selected_wan &&
                xray_config="$(belt_boot_profile current || render_client_config)"; then break; fi
            [ "${OWRT_REMOTE_SERVICE_LOG:-0}" = 1 ] || return 1
            log "Router Orchestrator Xray: повтор загрузки через ${delay}s"
            sleep "$delay"
            delay=60
        done
    fi
    xray_control_stopped && return 0
    truthy "$(uci_get enabled 0)" || return 1
    xray_bin="$(xray_bin_path)"
""" + source[end:]
    source = replace(source, '\twhile truthy "$(uci_get wan_direct 0)"; do',
                     '\twhile truthy "$(uci_get wan_direct 0)"; do\n\t\txray_control_stopped && return 1')
    source = replace(source, 'wan_reconcile_xray() {\n',
                     'wan_reconcile_xray() {\n\t[ ! -d /tmp/owrt-remote-panel-update/lock ] && [ ! -e /etc/owrt-remote/belt-pending-stage ] || return 0\n')
    source = replace(source, 'heartbeat_apply_hub_update() {\n',
                     'heartbeat_apply_hub_update() {\n\t[ ! -d /tmp/owrt-remote-panel-update/lock ] && [ ! -e /etc/owrt-remote/belt-pending-stage ] || return 0\n')
    source = replace(source, '\txray_control_dispatch "$response" || log',
                     '\t[ -d /tmp/owrt-remote-panel-update/lock ] || [ -e /etc/owrt-remote/belt-pending-stage ] || xray_control_dispatch "$response" || log')
    source = replace(source, '\tensure_xray_available\n', '\tbelt_boot_ready trial || return 1\n')
    source = replace(source, '\txray_prepare_timed install_xray_tmp\n', '\tbelt_boot_ready restore\n')
    source = replace(source, '\txray_prepare_timed prepare_xray\n', '\tbelt_boot_ready restore\n')
    return source


def transaction_agent_source(source):
    source = replace(source, 'heartbeat_self_heal() {',
                     (ASSETS / "transaction.sh").read_text() + "\nheartbeat_self_heal() {\n"
                     "\tbelt_transaction_active && return 0")
    previous = '[ ! -d /tmp/owrt-remote-panel-update/lock ] && [ ! -e /etc/owrt-remote/belt-pending-stage ] || return 0'
    source = replace(source, previous, 'belt_transaction_active && return 0', count=2)
    source = replace(source, 'tachyon_reconcile_xray || log', 'belt_transaction_active || tachyon_reconcile_xray || log')
    source = replace(source, '[ -d /tmp/owrt-remote-panel-update/lock ] || [ -e /etc/owrt-remote/belt-pending-stage ] || xray_control_dispatch',
                     'belt_transaction_active || xray_control_dispatch')
    return source


def client_heartbeat_source(source):
    source = replace(source, 'send_heartbeat() {',
                     (ASSETS / "client-heartbeat.sh").read_text() + "\nsend_heartbeat() {")
    source = replace(source, '  "belt_agent_build":', '  "reverse_observations": true,\n  "belt_agent_build":')
    source = replace(source, '"$dir/metrics" "$dir/last"; rmdir',
                     '"$dir/metrics" "$dir/last" "$dir/overview"; rmdir')
    source = replace(source, 'rc=0; reason=ok; elapsed_ms=$elapsed',
                     'rc=0; reason=$reason; elapsed_ms=$elapsed')
    source = replace(source, '\t\t\t\t# Stable OK messages',
                     '\t\t\t\treason=ok\n'
                     '\t\t\t\tif [ "$(jsonfilter -i "$response" -e "@.heartbeat_ignored" 2>/dev/null)" = true ]; then reason=ignored; fi\n'
                     '\t\t\t\t# Stable OK messages')
    return replace(source, '\t\t\t\tcat "$response"\n',
                   '\t\t\t\tclient_heartbeat_record "$response" "$dir" "$endpoint" "$hub_url" "$tmp" || true\n'
                   '\t\t\t\tcat "$response"\n')


def control_source(source):
    # The stock host-control probe requires timeout, which the Netis image
    # does not ship. Run the existing HTTPS heartbeat with its own deadline.
    return replace(source,
        "    timeout 12 /usr/sbin/owrt-remote heartbeat host-control-check >/dev/null 2>&1",
        """    (
        receipt="$(mktemp /tmp/belt-host-proof.XXXXXX)" || exit 1
        trap 'rm -f "$receipt"' EXIT
        /usr/sbin/owrt-remote heartbeat host-control-check >"$receipt" 2>/dev/null &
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
        [ "$rc" = 0 ] && [ "$(jsonfilter -i "$receipt" -e '@.belt_reverse_ready')" = true ]
    )""").replace(
        'Heartbeat с новым адресом не подтверждён; возвращаю прежний адрес.',
        'HUB не подтвердил LuCI и SSH с новым адресом; возвращаю прежний адрес.')


def inventory():
    spec = importlib.util.spec_from_file_location("router_inventory", ROOT / "scripts/router-update-manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.FILES


def sign(key, path):
    subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin",
                    "-in", str(path), "-out", str(path) + ".sig"], check=True)



def branded_agent_ui(name, data, product, upstream, sequence):
    # Apply branding only to the independently signed fork package.
    if name == "www/cgi-bin/owrt-remote":
        source = data.decode().replace("OWRT Hub <b>v126</b>", "Router Orchestrator")
        source = source.replace("OWRT Hub v126", "Router Orchestrator").replace("OWRT Hub", "Router Orchestrator")
        source = replace(source, "Обновление Router Orchestrator на этом роутере из GitHub.",
                         "Доступная сборка проверяется по подписанному каталогу HUB.")
        source = replace(source, '<span>Router ID: $(h "$router_id")</span></div>',
                         '<span>Router ID: $(h "$router_id")</span></div>'
                         '<p>Продукт ' + product["product_version"] + ' · агент ' + product["agent_version"]
                         + ' · последовательность ' + str(sequence) + '</p>'
                         '<p>Upstream · luci-app-owrt-remote ' + upstream + '</p>')
        return source.encode()
    if name == "www/luci-static/resources/view/owrt_remote.js":
        return replace(data.decode(), "OWRT Hub v126", "Router Orchestrator", count=2).encode()
    if name == "usr/share/luci/menu.d/luci-app-owrt-remote.json":
        return replace(data.decode(), '"title": "OWRT Hub"', '"title": "Router Orchestrator"').encode()
    return data


def client_update_asset(source):
    source = replace(source, "(data.version ? ' · В GitHub: ' + data.version : '')",
                     "(data.status === 'available' && data.version ? ' · Подписанный каталог HUB: ' + data.version : '')")
    source = replace(source, "install.hidden = data.status !== 'available';",
                     "install.hidden = data.remote_install || data.status !== 'available';")
    source = replace(source, "if (pendingInstall || !job || job.status !== 'available') return;",
                     "if (pendingInstall || !job || job.remote_install || job.status !== 'available') return;")
    # Keep the existing explicit check button. A page visit must not contact HUB.
    return replace(source, """  poll().then(function (data) {
    if (data && (data.status === 'idle' || data.status === 'succeeded' || (!busy() && Date.now() / 1000 - (data.updated_at || 0) > 600))) checkNow();
  });""", "")


def client_panel(source, *, reverse_overview=False):
    start = source.index("render_donate_page() {")
    end = source.index("render_page() {", start)
    overview = (ASSETS / "client-overview.sh").read_text()
    if reverse_overview:
        helpers = (ASSETS / "client-heartbeat.sh").read_text().split("client_heartbeat_record()", 1)[0]
        overview = helpers + (ASSETS / "client-reverse-overview.sh").read_text() + overview
        overview = replace(overview, "\n}\n\nclient_overview_json", "\n\tclient_reverse_overview\n}\n\nclient_overview_json")
        overview = replace(overview, '"available_sequence":"%s"}', '"available_sequence":"%s",'
                           '"heartbeat_at":"%s","reverse_checked_at":"%s","reverse_luci":"%s","reverse_ssh":"%s"}')
        overview = replace(overview, '"$hub_state" "$update_status" "$offer"', '"$hub_state" "$update_status" "$offer" '
                           '"$heartbeat_stamp" "$reverse_stamp" "$reverse_luci" "$reverse_ssh"')
    source = source[:start] + overview + "\n" + source[end:]
    source = replace(source, "\tdonate) render_donate_page; exit 0 ;;\n", "")
    start = source.index('    <div class="routerNavCaption">Сообщество</div>')
    end = source.index("  </nav>", start)
    source = source[:start] + source[end:]
    source = replace(source, 'action="$(param action)"\n\nif [ "$action" = panel_update ]; then',
                     'action="$(param action)"\n\nif [ "$action" = overview ]; then client_overview_json; exit 0; fi'
                     '\n\nif [ "$action" = panel_update ]; then')
    source = replace(source, 'if xray_running; then\n\t\txray_state=', 'client_overview\n\tif [ "$xray_state" = running ]; then'
                     '\n\t\txray_state=')
    source = replace(source, 'xray_state="Остановлен"\n\t\txray_tone="bad"',
                     'case "$xray_state" in stopped) xray_state="Остановлен" ;; *) xray_state="Не подтверждено" ;; esac'
                     '\n\t\txray_tone="warn"')
    start = source.index('<span>Router ID: $(h "$router_id")</span></div>')
    end = source.index('  <section class="grid" id="routerStatus">', start)
    source = source[:start] + """</div>
  <details class="panel"><summary>Версии и сведения об установке</summary>
    <p>Продукт · $(h "${product_version:-—}")</p><p>Агент · $(h "${agent_version:-—}")</p>
    <p>Подписанная сборка · $(h "${build_sequence:-—}")</p><p>Xray · $(h "${xray_version:-—}")</p>
    <p><a href="https://github.com/kzolotarev95/luci-app-owrt-remote" rel="noreferrer">Upstream · luci-app-owrt-remote</a> $(h "${upstream_version:-—}")</p>
    <label>Технический ID <input readonly value="$(h "$router_id")" onclick="this.select()"></label>
  </details>
""" + source[end:]
    source = replace(source, '\tmetric "Сервис procd" "$service_state" "$service_tone"',
                     """	case "$agent_state" in
		running) metric "Служба агента" "Работает" good ;;
		stopped) metric "Служба агента" "Остановлена" warn ;;
		*) metric "Служба агента" "Не подтверждено" warn ;;
	esac
	metric "Автозапуск" "$service_state" "$service_tone"
	case "$hub_state" in
		acknowledged) metric "Heartbeat" "Последний подтверждён HUB" ;;
		authorization) metric "Heartbeat" "HUB отклонил учётные данные" warn ;;
		network) metric "Heartbeat" "Последняя попытка: HUB недоступен" warn ;;
		tls) metric "Heartbeat" "Последняя попытка: ошибка TLS" warn ;;
		unconfigured) metric "Heartbeat" "Адрес HUB не настроен" ;;
		failed) metric "Heartbeat" "Последняя попытка не удалась" warn ;;
		*) metric "Heartbeat" "Подтверждения пока нет" ;;
	esac
	metric "Каналы LuCI и SSH" "Проверяются в HUB"
""".rstrip())
    if reverse_overview:
        source = replace(source, 'case "$xray_state" in stopped) xray_state="Остановлен" ;;',
                         'case "$xray_state" in stopped) xray_state="Остановлен"; xray_tone="bad" ;;')
        source = replace(source, '\t\txray_tone="warn"\n\tfi', '\t\t: "${xray_tone:=warn}"\n\tfi')
        source = source.replace('metric "Служба агента" "Остановлена" warn', 'metric "Служба агента" "Остановлена" bad')
        source = replace(source, '\tmetric "Каналы LuCI и SSH" "Проверяются в HUB"',
                         '\tclient_reverse_metric "LuCI (обратный канал)" "$reverse_luci"\n'
                         '\tclient_reverse_metric "SSH (обратный канал)" "$reverse_ssh"')
        source = replace(source, 'metric "Heartbeat" "Последний подтверждён HUB" ;;',
                         'metric "Heartbeat" "${heartbeat_stamp:-Нет подтверждения}" good ;;')
        source = replace(source, 'case "$hub_state" in\n', 'case "$hub_state" in\n'
                         '\t\tstale) metric "Heartbeat" "Устарел · ${heartbeat_stamp:-—}" bad ;;\n')
        source = source.replace('"HUB отклонил учётные данные" warn', '"HUB отклонил учётные данные" bad')
        source = source.replace('"Последняя попытка: HUB недоступен" warn', '"Последняя попытка: HUB недоступен" bad')
        source = source.replace('"Последняя попытка: ошибка TLS" warn', '"Последняя попытка: ошибка TLS" bad')
        source = source.replace('"Последняя попытка не удалась" warn', '"Последняя попытка не удалась" bad')
        source = replace(source, '\tesac\n\tclient_reverse_metric',
                         '\tesac\n\tif [ "$hub_state" != acknowledged ] && [ -n "$heartbeat_stamp" ]; then\n'
                         '\t\tmetric "Последнее подтверждение HUB" "$heartbeat_stamp"\n\tfi\n\tclient_reverse_metric')
    source = source.replace("Xray туннель", "Процесс Xray").replace("Xray настройки", "Настройки Xray")
    source = source.replace("Обновление панели", "Обновление агента").replace("Проверить обновление панели", "Проверить обновление агента")
    source = source.replace("Запустить Remote", "Запустить агент").replace("Остановить Remote", "Остановить агент").replace("Перезапустить Remote", "Перезапустить агент")
    source = source.replace("например http://VPS_IP:8088.", "из мастера установки в HUB.")
    source = source.replace('Доступная сборка проверяется по подписанному каталогу HUB.',
                            'Для первой установки используйте мастер установки в HUB. Fleet Updater обновляет агент по подписанному каталогу. Xray управляется отдельно.')
    source = replace(source, '<button class="btn clearBtn" name="action" value="clear_config">Очистить Конфигурацию</button>',
                     '<button class="btn clearBtn" name="action" value="clear_config"'
                     """ onclick="return confirm('Сброс удалит параметры подключения и может оборвать удалённый доступ. Продолжить?')">Сбросить подключение</button>""")
    source = replace(source, '      <div class="formgrid">\nEOF\n\tfield router_id',
                     '      <details class="clientAdvanced"><summary>Расширенные параметры подключения</summary><div class="formgrid">\nEOF\n\tfield router_id')
    source = replace(source, '      </div>\n      <div class="actions saveActions">', '      </div></details>\n      <div class="actions saveActions">')
    source = replace(source, '</style>\n</head>\n<body class="routerShell">', """.routerShell :is(.panel,.formgrid,.metricLine,.routerConnectionNode){min-width:0;overflow-wrap:anywhere}
.routerShell .clientAdvanced>summary,.routerShell details>summary{cursor:pointer;padding:12px 0}
.routerShell details input[readonly]{width:100%;max-width:28rem;box-sizing:border-box;font-size:16px}
@media(max-width:600px){.routerShell .formgrid{grid-template-columns:1fr}.routerShell .routerTopActions{min-width:0;flex-wrap:wrap}
.routerShell :is(input:not([type=checkbox]),select,textarea){font-size:16px}}
</style>
</head>
<body class="routerShell">""")
    if reverse_overview:
        source = replace(source, '.routerShell .clientAdvanced>summary',
                         '.routerShell .metric.unknown strong{color:var(--muted)}\n'
                         '.routerShell .clientAdvanced>summary')
    return source


def build(output, key):
    public = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout"])
    kind = subprocess.check_output(["openssl", "pkey", "-pubin", "-noout", "-text_pub"], input=public)
    if not kind.startswith(b"ED25519 Public-Key:"):
        raise ValueError("Router Orchestrator agent requires a separate Ed25519 key")
    if public == (ROOT / "files/etc/owrt-remote/panel-update-public-key.pem").read_bytes().replace(b"\r\n", b"\n"):
        raise ValueError("Upstream agent signing key is not valid for Router Orchestrator")
    with tempfile.TemporaryDirectory(prefix=".belt-agent-", dir=output.parent) as temp:
        stage = Path(temp) / "bundle"
        from hashlib import sha256
        der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=public)
        prepare_bundle(stage, signing_pin=sha256(der).hexdigest())
        for name in ("router-update.manifest", "local.manifest"):
            sign(key, stage / name)
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)


def installer_preflight_source():
    return (ASSETS / "session.sh").read_text() + (ASSETS / "installer-preflight.sh").read_text() + "\n" + (ASSETS / "transaction.sh").read_text()


def mobile_preflight_source(source):
    begin = source.index('release="$(sed')
    end = source.index('pending=/etc/owrt-remote/belt-pending-stage', begin)
    source = source[:begin] + (
        "ro_platform\nbelt_legacy_transaction_active && ro_fail RO_TRANSACTION "
        "'Завершите прежнюю транзакцию миграции'\n") + source[end:]
    source = replace(source, 'elif [ ! -e /etc/config/owrtremote ] && [ ! -e /usr/sbin/owrt-remote ] && [ ! -e /etc/init.d/owrt-remote ]; then',
                     'elif [ ! -e /etc/config/owrtremote ] && { [ -s /root/.ro-distribution/bundle/complete ] || '
                     '{ [ ! -e /usr/sbin/owrt-remote ] && [ ! -e /etc/init.d/owrt-remote ]; }; }; then')
    source = replace(source, """else
    die 'Неполная установка. Выберите восстановление существующей карточки в HUB.'
fi""",
                     """elif [ -s /etc/config/owrtremote ] && [ ! -L /etc/config/owrtremote ]; then
    mode=recovery
else
    ro_fail RO_IDENTITY 'Нет подтверждаемой конфигурации для восстановления'
fi""")
    begin = source.index("printf 'OpenWrt %s", source.index('installed="$(cat'))
    end = source.index('# Lock a stable root-owned directory', begin)
    source = source[:begin] + 'ro_info RO_MODE "$mode"\nro_dependencies "$tmp"\n' + source[end:]
    source = replace(source, 'SEQ=@SEQUENCE@', installer_preflight_source() + "\nSEQ=@SEQUENCE@")
    return source


def prepare_bundle(stage, sequence=None, revision=None, signing_pin=None):
    if signing_pin is not None and not re.fullmatch(r"[a-f0-9]{64}", signing_pin):
        raise ValueError("Invalid installation signing key pin")
    pin = signing_pin or "@RO_TRUST_SHA256@"
    if sequence is not None and (type(sequence) is not int or not 1 <= sequence <= 999999999
                                 or not revision or not re.fullmatch(r"[a-f0-9]{40}", revision)):
        raise ValueError("Invalid fork release identity")
    reviewed = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
    version, release = reviewed["upstream_version"], reviewed["upstream_release"]
    expected = f"{version} {release}"
    if (not re.fullmatch(r"[1-9][0-9]{0,8} [1-9][0-9]{0,8}", expected)
            or reviewed["upstream_tag"] != f"v{version}-r{release}"
            or (ROOT / "files/usr/share/owrt-remote/panel-version").read_text().strip() != expected):
        raise ValueError("Upstream router version does not match the reviewed release input")
    stage.mkdir(mode=0o700)
    manifest = ["OWRT_ROUTER_UPDATE 1", f"version {version}", f"release {release}"]
    files = dict(inventory())
    if sequence is not None and sequence >= 10:
        files["usr/bin/ro"] = "0755"

    if sequence is not None:
        files["usr/share/owrt-remote/belt-agent-build"] = "0644"
    if sequence is not None and sequence >= 6:
        files["usr/share/owrt-remote/product-versions.json"] = "0644"
    log_files = ("etc/init.d/owrt-remote-logs", "usr/lib/owrt-remote/logs.sh")
    files.update(dict.fromkeys(log_files, "0755"))
    product = None
    if sequence is not None and sequence >= 7:
        product = json.loads((ROOT / "deploy/router-orchestrator/versions.json").read_bytes())
        if not all(re.fullmatch(r"[0-9][0-9A-Za-z.-]{0,40}", product[field])
                   for field in ("product_version", "agent_version")):
            raise ValueError("Invalid product or agent presentation version")
    transform_update_ui = client_update_asset if sequence is not None and sequence >= 9 else update_ui
    for name, mode in files.items():
        if name == "usr/bin/ro":
            data = replace((ASSETS / "ro.sh").read_text(), "# RO_SESSION",
                           (ASSETS / "session.sh").read_text()).encode()
        elif name == "usr/share/owrt-remote/belt-agent-build":
            data = f"{sequence} {revision}\n".encode()
        elif name == "usr/share/owrt-remote/product-versions.json":
            data = (ROOT / "deploy/router-orchestrator/versions.json").read_bytes()
        elif name in log_files:
            data = subprocess.check_output(["git", "show", f"{BELT_BASE}:files/{name}"], cwd=ROOT)
        elif name == "usr/lib/owrt-remote/panel-update.sh":
            data = (ASSETS / "panel-update.sh").read_bytes()
        elif name == "usr/lib/owrt-remote/upgrade.sh":
            data = b'#!/bin/sh\nexec sh /usr/lib/owrt-remote/panel-update.sh check\n'
        else:
            data = (ROOT / "files" / name).read_bytes()
        if product:
            data = branded_agent_ui(name, data, product, reviewed["upstream_tag"], sequence)
        if sequence is not None and sequence >= 9:
            if name == "www/luci-static/resources/view/owrt_remote.js":
                view = "luci-reverse-overview.js" if sequence >= 10 else "luci-overview.js"
                data = (ASSETS / view).read_bytes()
            elif name == "www/cgi-bin/owrt-remote":
                data = client_panel(data.decode(), reverse_overview=sequence >= 10).encode()
        if name == "usr/sbin/owrt-remote":
            source = agent_source(data.decode())
            if sequence is not None and sequence >= 10:
                source = transaction_agent_source(client_heartbeat_source(source))
            if sequence is not None and sequence >= 9:
                source = replace(source, "\tdoctor)\n", """	xray-status)
		binary="$(xray_bin_path)"
		state=stopped
		for pid in $(xray_pids); do
			if [ "/proc/$pid/exe" -ef "$binary" ]; then
				state=running
				break
			fi
			# A matching command line alone does not confirm the process.
			[ ! -d "/proc/$pid" ] || [ -e "/proc/$pid/exe" ] || state=unknown
		done
		printf '%s\\n' "$state"
		;;
	xray-version)
		binary="$(xray_bin_path)"
		# Some historical builds print the version before looking at stdin.
		[ -x "$binary" ] && "$binary" version </dev/null 2>/dev/null | sed -n '1{/^Xray [0-9]/p;}'
		;;
	doctor)
""")
            data = source.encode()
        if name == "usr/lib/owrt-remote/control.sh":
            data = control_source(data.decode()).encode()
        if name == "usr/lib/owrt-remote/logs.sh" and sequence is not None and sequence >= 4:
            # openssl is already required by the verified installer. Some
            # stock OpenWrt builds omit the BusyBox base64 applet entirely.
            data = replace(data.decode(), r"""base64 <"$chunk" | tr -d '\r\n'""",
                           'openssl base64 -A -in "$chunk" || { rm -f "$chunk"; log_close; return 1; }').encode()
        if name == "etc/init.d/owrt-remote-logs":
            data = replace(data.decode(), "start_service() {\n", """start_service() {
    [ ! -e /etc/owrt-remote/belt-pending-stage ] || [ "${OWRT_BELT_TRANSACTION_START:-0}" = 1 ] || return 1
""").encode()
        if name == "etc/init.d/owrt-remote":
            data = replace(data.decode(), "start_service() {\n", """start_service() {
    if [ -e /etc/owrt-remote/belt-pending-stage ] && [ "${OWRT_BELT_TRANSACTION_START:-0}" != 1 ]; then
        logger -t owrt-remote 'Router Orchestrator recovery must finish before starting the agent'
        return 1
    fi
""").encode()
        if name == "etc/init.d/owrt-remote":
            data = replace(data.decode(), '\t/usr/sbin/owrt-remote wan-cleanup', '\t[ ! -f /tmp/owrt-remote-panel-update/lock/belt-trial ] || return 0\n\t/usr/sbin/owrt-remote wan-cleanup').encode()
        if name == "etc/hotplug.d/iface/99-owrt-remote":
            data = replace(data.decode(), 'if [ "$direct_wan" = 1 ]; then\n\t\t# Heartbeat',
                           '[ ! -d /tmp/owrt-remote-panel-update/lock ] && [ ! -e /etc/owrt-remote/belt-pending-stage ] || exit 0\n\tif [ "$direct_wan" = 1 ]; then\n\t\t# Heartbeat').encode()
        if name == "www/cgi-bin/owrt-remote":
            data = b"\n".join(line for line in data.split(b"\n")
                              if b'class="routerNavItem routerDonate"' not in line
                              and b't.me/+' not in line
                              and b'<div class="routerNavCaption">' not in line
                              and b'<div class="routerNavSep">' not in line)
            asset = hashlib.sha256(transform_update_ui((ROOT / "files/www/luci-static/resources/owrt_remote_update.js").read_text()).encode()).hexdigest()[:16]
            data, count = re.subn(rb'(?m)^OWRT_REMOTE_UPDATE_ASSET_VERSION="[^"]*"$',
                                  f'OWRT_REMOTE_UPDATE_ASSET_VERSION="{asset}"'.encode(), data)
            if count != 1:
                raise ValueError("Unexpected upstream update UI cache key")
        if name == "www/luci-static/resources/owrt_remote_update.js":
            data = transform_update_ui(data.decode()).encode()
        path = stage / "files" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        data = data.replace(b"@RO_TRUST_SHA256@", pin.encode())
        path.write_bytes(data)
        manifest.append(f"{hashlib.sha256(data).hexdigest()} {mode} {name}")
    inventory_file = stage / "router-update.manifest"
    inventory_file.write_text("\n".join(manifest) + "\n")
    install = stage / "install.sh"
    install.write_text(install_source(sequence, version).replace("@RO_TRUST_SHA256@", pin))
    for path in (install, stage / "files/usr/sbin/owrt-remote"):
        subprocess.run(["sh", "-n", str(path)], check=True)
    assets = [install, inventory_file]
    if sequence is not None:
        recovery = stage / "recovery.sh"
        recovery_source = (ASSETS / recovery.name).read_text()
        if sequence >= 10:
            recovery_source = replace(recovery_source,
                'if [ "$stage" = /root/.belt-mobile/bundle ] && [ "$(cat /root/.belt-mobile/mode)" = fresh ]; then',
                'if [ "$stage" = /root/.ro-distribution/bundle ] || { [ "$stage" = /root/.belt-mobile/bundle ] && '
                '[ "$(cat /root/.belt-mobile/mode)" = fresh ]; }; then')
        recovery.write_text(recovery_source.replace("@RO_TRUST_SHA256@", pin))
        subprocess.run(["sh", "-n", str(recovery)], check=True)
        assets.append(recovery)
    if sequence is not None and sequence >= 4:
        for name in ("mobile.sh", "mobile-worker.sh", "token.sh"):
            src = ROOT / "tools/set_belt_agent_token.sh" if name == "token.sh" else ASSETS / name
            dest = stage / name
            content = src.read_text()
            if name == "mobile.sh":
                if sequence >= 10:
                    content = mobile_preflight_source(content)
                else:
                    content = replace(content, "SEQ=@SEQUENCE@", (ASSETS / "session.sh").read_text() + "SEQ=@SEQUENCE@")
                    content = replace(content, "exec 8</root", "ro_session_select || die 'setsid unavailable'\nexec 8</root")
                content = replace(content, "# RO_PROGRESS", (ASSETS / "install-progress.sh").read_text())
            if sequence >= 10 and name == "mobile-worker.sh":
                content = replace(content, 'report() {\n',
                                  'report() {\n    printf \'INFO [RO_INSTALL] %s\\n\' "$2"\n')
                content = replace(content, '        result "HOLD. Этап: $step.',
                                  '        printf \'FAIL [RO_INSTALL_%s] %s\\n\' "$stage_code" "$step" >&2\n'
                                  '        result "FAIL [RO_INSTALL_$stage_code]. Этап: $step.')

            dest.write_text(content.replace("@SEQUENCE@", str(sequence)).replace("@REVISION@", revision).replace("@RO_TRUST_SHA256@", pin))
            subprocess.run(["sh", "-n", str(dest)], check=True)
            assets.append(dest)
    if sequence is not None and sequence >= 10:
        loader = stage / "public-install.sh"
        content = replace((ASSETS / loader.name).read_text(), '# RO_PREFLIGHT', installer_preflight_source())
        repository = json.loads((ROOT / "deploy/router-orchestrator/repository.json").read_text())["release_repository"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+", repository):
            raise ValueError("Invalid public release repository")
        loader.write_text(content.replace("@RO_PUBLIC_REPOSITORY@", repository)
                          .replace("@SEQUENCE@", str(sequence)).replace("@REVISION@", revision))
        subprocess.run(["sh", "-n", str(loader)], check=True)
        assets.append(loader)
    outer = stage / "local.manifest"
    outer.write_text("OWRT_LOCAL_ROUTER_V126 1\n" + "".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
        for path in assets))


def update_ui(source):
    return replace(source, "install.hidden = data.status !== 'available';",
                   "install.hidden = data.status !== 'available' || data.remote_install === true;")


def pilot_helpers():
    """Reuse the reviewed read-only WAN and Xray helpers in the signed installer."""
    wan = (ROOT / "files/usr/lib/owrt-remote/wan.sh").read_text()
    agent = (ROOT / "files/usr/sbin/owrt-remote").read_text()

    def function(source, name):
        match = re.search(rf"(?ms)^{name}\(\) \{{\n.*?^\}}\n", source)
        if not match:
            raise ValueError(f"Missing reviewed helper {name}")
        return match[0]

    names = ("wan_ip_literal", "wan_interfaces", "wan_interface_device", "wan_interface_ready",
             "wan_select_interface", "wan_device", "wan_dns_server")
    parser = replace(function(wan, "wan_dns_a_reply"), 'print "ok", ips[i]; exit',
                     'if(!emitted[ips[i]]++) print "ok", ips[i]; matched=1')
    parser = replace(parser, 'if(timed_out) print "timeout"',
                     'if(matched) exit\n\t\t\tif(timed_out) print "timeout"')
    query, = re.findall(r'(?m)^\s*(reply="\$\(LC_ALL=C nslookup .* \|\| rc=\$\?)$', wan)
    mark, = re.findall(r'(?m)^PODKOP_BYPASS_MARK=(0x[0-9a-fA-F]+)$', wan)
    return (f'PODKOP_BYPASS_MARK={mark}\n'
            + "".join(function(agent, name) for name in ("truthy", "xray_bin_path"))
            + "".join(function(wan, name) for name in names) + parser
            + 'pilot_wan_lookup() {\n    local host="$1" dns="$2" reply rc=0\n    ' + query
            + '\n    printf "%s\\n" "$reply" | wan_dns_a_reply "$host" "$rc"\n}\n')


def install_source(sequence=None, version=126):
    source = (ROOT / "scripts/router-v126-local.sh").read_text()
    source = replace(source, "/panel-update-public-key.pem", "/belt-agent-public-key.pem")
    if sequence is not None and sequence >= 11:
        source = replace(source, "V126_ROUTER_FAILED:", "RO_INSTALL:")
    source = replace(source, "local-v126-r", "belt-v126-r")
    source = replace(source, 'rm -f "$lock/pid";rmdir', 'rm -f "$lock/pid" "$lock/approve" "$lock/heartbeat.json" "$lock/belt-awaiting" "$lock/belt-trial" "$lock/belt-cancel";rmdir')
    source = replace(source, '        restore || { echo "Recovery incomplete; backup=$backup" >&2; }',
                     '''        if restore; then echo BELT_AGENT_RESTORED
        else echo "Recovery incomplete; backup=$backup" >&2; fi''')
    # Publish a complete code snapshot in one rename. A power cut during
    # copying must not leave the next attempt using a partial backup.
    begin = source.index('            mkdir -p "$backup/files"')
    end = source.index('            done\n', begin) + len('            done\n')
    snapshot = source[begin:end].replace('"$backup', '"$scratch')
    source = source[:begin] + '            scratch="$(mktemp -d "$backup.tmp.XXXXXX")"\n' + snapshot + (
        '            sync\n            mv "$scratch" "$backup"\n') + source[end:]
    source = replace(source, 'restore() {\n', """restore() {
    was_running="$(cat "$backup/running")" || return 1
    case "$was_running" in 0|1) ;; *) return 1 ;; esac
""")
    hooks = (ASSETS / "session.sh").read_text() + pilot_helpers() + (ASSETS / "fresh.sh").read_text() + (ASSETS / "pilot.sh").read_text()
    source = replace(source, 'if [ -f "$backup/pending" ];then', hooks + '''
if [ -f "$backup/pending" ];then
    [ "$action" != check ] || die 'pending agent update requires recovery'
''')
    source = replace(source, '            [ "$(uci -q get owrtremote.main.transport_security || echo tls)" = tls ] || die \'apply the TLS config from Hub first\'',
                     '            pilot_preflight')
    source = replace(source, '    sync\n    [ "$was_running" = 0 ] || "$service" restart',
                     '''    previous_matches || return 1
    sync || return 1
    if [ "$was_running" = 1 ]; then
        OWRT_BELT_TRANSACTION_START=1 "$service" restart && "$service" running || return 1
        [ -n "$ROOT" ] || pilot_verify_restored_service || return 1
    fi''')
    source = replace(source, '    for path in $paths;do\n        if [ -f "$backup/files/$path.missing" ];then rm',
                     '''    [ -n "$ROOT" ] || { sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore && pilot_restore; } || return 1
    for path in $(printf '%s\n' $paths | grep -Fxv etc/init.d/owrt-remote) etc/init.d/owrt-remote; do
        if [ -f "$backup/files/$path.missing" ];then rm''')
    source = replace(source, 'then rm -f "$ROOT/$path"\n',
                     'then rm -f "$ROOT/$path" || return 1\n')
    source = replace(source, '    rm -f "$backup/pending"\n', '    rm -f "$backup/pending" || return 1\n')
    source = replace(source, '        printf \'%s\\n\' "$was_running" >"$backup/running"',
                     '        [ -n "$ROOT" ] || pilot_backup\n        printf \'%s\\n\' "$was_running" >"$backup/running"')
    source = replace(source, "        changed=1\n", '        changed=1\n        printf \'%s\\n\' "$stage" >"$lock/belt-trial"\n')
    source = replace(source, '        for path in $paths;do\n            mode=',
                     '''        for path in etc/init.d/owrt-remote $(printf '%s\n' $paths | grep -Fxv etc/init.d/owrt-remote); do
            mode=''')
    source = replace(source, '        [ "$was_running" = 0 ] || "$service" restart',
                     '        [ "$was_running" = 0 ] || OWRT_BELT_TRANSACTION_START=1 "$service" restart')
    source = replace(source, '    install)\n        if matches;then echo V126_ROUTER_ALREADY_INSTALLED;exit 0;fi',
                     '''    check|install)
        if matches; then
            [ "$action" != check ] || [ -n "$ROOT" ] || pilot_preflight
            echo V126_ROUTER_ALREADY_INSTALLED
            exit 0
        fi''')
    source = replace(source, '        printf \'%s\\n\' \'V126_ROUTER_STAGE=backup\'',
                     '''        [ "$action" != check ] || exit 0
        printf '%s\\n' 'V126_ROUTER_STAGE=backup' ''')
    source = replace(source, '    rm -f "$backup/pending" || return 1',
                     '    [ -n "$ROOT" ] || pilot_restore_logs || return 1\n    rm -f "$backup/pending" || return 1')
    source = replace(source, '        printf \'%s\\n\' "$stage" >"$lock/belt-trial"',
                     '        printf \'%s\\n\' "$stage" >"$lock/belt-trial"\n        [ -n "$ROOT" ] || pilot_stop_logs')
    if sequence is not None:
        source = replace(source, 'belt-v126-r${candidate_release}-backup', f'belt-fork-{sequence}-backup')
        source = replace(source, 'if [ -f "$backup/pending" ];then', """for pending in "$ROOT"/etc/owrt-remote/belt-*/pending; do
    [ ! -f "$pending" ] || [ "$pending" = "$backup/pending" ] ||
        die 'recover the earlier unfinished Router Orchestrator installation first'
done
if [ -f "$backup/pending" ];then""")
        source = replace(source, 'action=$1;stage=$2', """action=$1;stage=$2
if [ "$action" = recover ] && [ -z "$ROOT" ]; then
    [ "$(cat /etc/owrt-remote/belt-pending-stage)" = "$stage" ] || exit 1
fi""")
        source = replace(source, 'case "$action" in\n', '''case "$action" in
    recover)
        if [ -z "$ROOT" ]; then
            sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore || die 'early recovery requires the exact Xray executable'
            if [ -L /etc/rc.d/.belt-S99owrt-remote ] && ! "$service" running; then
                OWRT_BELT_TRANSACTION_START=1 "$service" start || die 'boot recovery could not start the agent'
            fi
            pilot_finish_recovery || die 'could not restore the agent boot entry'
        fi
        exit 0
        ;;
''')
        source = replace(source, '\"$service\" running >/dev/null 2>&1 && was_running=1 || true',
                         '[ "$action" = recover ] || { "$service" running >/dev/null 2>&1 && was_running=1 || true; }')
        source = replace(source, '        [ "$action" != check ] || exit 0', """        safe "$stage/recovery.sh"
        grep -Fqx "$(digest "$stage/recovery.sh")  recovery.sh" "$stage/local.manifest" || die 'recovery script checksum differs'
        [ "$action" != check ] || exit 0""")
        source = replace(source, '        : >"$backup/pending";sync',
                         '        [ -n "$ROOT" ] || pilot_arm_recovery\n        : >"$backup/pending";sync')
        source = replace(source, '    rm -f "$backup/pending" || return 1\n', """    if [ "$action" != recover ]; then
        [ -n "$ROOT" ] || [ -e /etc/owrt-remote/belt-pending-stage ] || return 1
    fi
    rm -f "$backup/pending" || return 1
    sync || return 1
    if [ "$action" != recover ]; then
        [ -n "$ROOT" ] || pilot_finish_recovery || return 1
    fi
""")
        source = replace(source, "    restore || die 'incomplete installation recovery failed'",
                         '''    [ -n "$ROOT" ] || : >"$lock/belt-trial"
    [ "$action" != recover ] || was_running="$(cat "$backup/running")"
    case "$was_running" in 0|1) ;; *) die 'invalid previous service state' ;; esac
    rm -f "$backup/complete"
    restore || die 'incomplete installation recovery failed'
''')
        source = replace(source, '        changed=0\n', """        changed=0
        [ -n "$ROOT" ] || pilot_finish_recovery || die 'could not restore the agent boot entry'
""")
        source = replace(source, '    rollback)\n', '''    rollback)
        [ -n "$ROOT" ] || pilot_arm_recovery
        : >"$backup/pending"
        sync
        : >"$lock/belt-trial"
''')
        # Refuse unrelated changes before arming an explicit rollback.
        source = replace(source, """        [ -n "$ROOT" ] || pilot_arm_recovery
        : >"$backup/pending"
        sync
        : >"$lock/belt-trial"
        [ -f "$backup/complete" ] || die 'complete local backup missing'
        matches || die 'later code edits detected; rollback refused'""",
                         """        [ -f "$backup/complete" ] || die 'complete local backup missing'
        matches || die 'later code edits detected; rollback refused'
        [ -n "$ROOT" ] || pilot_arm_recovery
        : >"$backup/pending"
        sync
        : >"$lock/belt-trial" """.rstrip())
        source = replace(source, '    check|install)\n', f"""    check|install)
        trust="$ROOT/etc/owrt-remote/belt-release-sequence"
        safe "$trust"
        seen=0; previous_manifest=''
        if [ -f "$trust" ]; then read -r seen previous_manifest <"$trust"; fi
        case "$seen" in ''|*[!0-9]*) die 'invalid fork high water mark' ;; esac
        manifest_hash="$(digest "$stage/router-update.manifest")"
        [ "$seen" -lt {sequence} ] || {{
            [ "$seen" = {sequence} ] && [ "$previous_manifest" = "$manifest_hash" ] ||
                die 'fork downgrade or reused release sequence'
        }}
""")
        source = replace(source, '        : >"$backup/complete";', f"""        printf '%s %s\\n' {sequence} "$manifest_hash" >"$trust.new"
        mv -f "$trust.new" "$trust"
        : >"$backup/complete";""")
    if sequence is not None and sequence >= 4:
        source = mobile_install_source(source)
    if sequence is not None and sequence >= 5:
        source = recovery_install_source(source)
    if sequence is not None and sequence >= 10:
        source = replace(source, '"$helper" "$$" "$stage" "$started" </dev/null >/dev/null 2>&1 &',
                         '"$helper" "$$" "$stage" "$started" </dev/null >/dev/null 2>&1 8>&- 9>&- &')
        source = replace(source, 'if [ -f "$backup/pending" ];then',
                         (ASSETS / "transaction.sh").read_text() +
                         "\n" + 'if [ -f "$backup/pending" ];then')
        source = replace(source, '        if [ -d "$backup" ];then previous_matches',
                         '        [ -n "$ROOT" ] || ! belt_legacy_transaction_active || '
                         'die "old transaction is incomplete; recovery files preserved"\n'
                         '        if [ -d "$backup" ];then previous_matches')
    if version != 126:
        source = replace(source, "'version 126'", f"'version {version}'")
        source = replace(source, "'expected version 126'", f"'expected version {version}'")
        source = replace(source, '[ "$version" -lt 126 ] || { [ "$version" = 126 ]',
                         f'[ "$version" -lt {version} ] || {{ [ "$version" = {version} ]')
    source = replace(source, "        matches || die 'installed files differ'",
                   '        [ -n "$ROOT" ] || { pilot_confirm; pilot_activate_logs; pilot_verify_snapshot; }\n        matches || die \'installed files differ\'')
    return distribution_install_source(source) if sequence is not None and sequence >= 10 else source


def distribution_install_source(source):
    source = replace(source, 'key="$ROOT/etc/owrt-remote/belt-agent-public-key.pem"',
                     '''distribution=0
if [ -z "$ROOT" ] && [ "$stage" = /root/.ro-distribution/bundle ]; then distribution=1; fi
key="$ROOT/etc/owrt-remote/belt-agent-public-key.pem"''')
    source = replace(source, '''if [ "$stage" = /root/.belt-mobile/bundle ] && [ -z "$ROOT" ] &&
        [ "$(cat /root/.belt-mobile/mode)" = fresh ]; then''',
                     '''if [ "$distribution" = 1 ] || { [ "$stage" = /root/.belt-mobile/bundle ] && [ -z "$ROOT" ] &&
        [ "$(cat /root/.belt-mobile/mode)" = fresh ]; }; then''')
    source = replace(source, 'safe "$backup"\n', '''if [ "$distribution" = 1 ]; then backup="$backup-distribution"; fi
safe "$backup"
''')
    source = replace(source, '# Shared by the signed agent',
                     (ASSETS / "distribution.sh").read_text() + '\n# Shared by the signed agent')
    source = replace(source, '            if [ "$fresh" = 1 ]; then fresh_preflight; else pilot_preflight; fi',
                     '''            if [ "$distribution" = 1 ]; then distribution_preflight
            elif [ "$fresh" = 1 ]; then fresh_preflight; else pilot_preflight; fi''')
    source = replace(source, '            if [ "$fresh" = 1 ]; then\n                safe /etc/owrt-remote',
                     '            if [ "$fresh" = 1 ] || [ "$distribution" = 1 ]; then\n                safe /etc/owrt-remote')
    source = replace(source, 'else [ -n "$ROOT" ] || pilot_backup; fi',
                     'else [ -n "$ROOT" ] || [ "$distribution" = 1 ] || pilot_backup; fi')
    source = replace(source, 'else [ -n "$ROOT" ] || pilot_stop_logs; fi',
                     'else [ -n "$ROOT" ] || [ "$distribution" = 1 ] || pilot_stop_logs; fi')
    source = replace(source, '''    else [ -n "$ROOT" ] || { sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore && pilot_restore; } || return 1; fi''',
                     '''    else [ -n "$ROOT" ] || [ "$distribution" = 1 ] ||
        { sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore && pilot_restore; } || return 1; fi''')
    source = replace(source, '[ -n "$ROOT" ] || [ "$fresh" = 1 ] || pilot_restore_logs',
                     '[ -n "$ROOT" ] || [ "$fresh" = 1 ] || [ "$distribution" = 1 ] || pilot_restore_logs')
    source = replace(source, '[ "$fresh" = 1 ] || sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore',
                     '[ "$fresh" = 1 ] || [ "$distribution" = 1 ] || sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore')
    source = replace(source, '        [ -n "$ROOT" ] || { pilot_confirm; pilot_activate_logs; pilot_verify_snapshot; }',
                     '''        [ -n "$ROOT" ] || [ "$distribution" = 1 ] || { pilot_confirm; pilot_activate_logs; pilot_verify_snapshot; }''')
    source = replace(source, 'if [ -z "$ROOT" ] && { [ "$(cat "$backup/log-new")" = 1 ]',
                     'if [ -z "$ROOT" ] && [ "$distribution" = 0 ] && { [ "$(cat "$backup/log-new")" = 1 ]')
    source = replace(source, '    if [ "${fresh:-0}" = 1 ] && [ -f "$backup/fresh-restored" ]; then',
                     '    if [ "$distribution" = 1 ] || { [ "${fresh:-0}" = 1 ] && '
                     '[ -f "$backup/fresh-restored" ]; }; then')
    begin = source.index("        printf '%s %s", source.index("could not journal the verified trial"))
    end = source.index('\n        : >"$backup/complete"', begin)
    marker = source[begin:end]
    source = source[:begin] + '''        if [ "$distribution" = 1 ]; then
            printf '%s\n' "$manifest_hash" >"$stage/complete.new"
            mv "$stage/complete.new" "$stage/complete"
        else
''' + marker + '\n        fi' + source[end:]
    source = replace(source, '        echo V126_ROUTER_ROLLED_BACK',
                     '        [ "$distribution" = 0 ] || rm -f "$stage/complete"\n'
                     '        echo V126_ROUTER_ROLLED_BACK')
    source = replace(source, '        if [ "$repair" = 0 ] && matches; then',
                     '''        if [ "$repair" = 0 ] && matches; then
            if [ "$distribution" = 1 ]; then
                [ ! -e /etc/config/owrtremote ] || die 'RO_DISTRIBUTION: already connected; use Fleet Updater'
                printf '%s\n' "$manifest_hash" >"$stage/complete.new"
                mv "$stage/complete.new" "$stage/complete"
                echo V126_ROUTER_ALREADY_INSTALLED
                exit 0
            fi''')
    source = replace(source, '''    for path in $paths; do
        [ ! -e "/$path" ] && [ ! -L "/$path" ] || die "existing component /$path"
    done''',
                     '''    if ! distribution_matches; then
        for path in $paths; do
            [ ! -e "/$path" ] && [ ! -L "/$path" ] || die "existing component /$path"
        done
    fi''')
    return source


def mobile_install_source(source):
    source = replace(source, 'safe "$key"\n', """if [ "$stage" = /root/.belt-mobile/bundle ] && [ -z "$ROOT" ] &&
        [ "$(cat /root/.belt-mobile/mode)" = fresh ]; then
    key="$stage/mobile.key"
    [ "$(openssl pkey -pubin -in "$key" -outform DER | sha256sum | cut -d' ' -f1)" = @RO_TRUST_SHA256@ ] || die 'fresh trust fingerprint mismatch'
fi
safe "$key"
""")
    source = replace(source, '            pilot_preflight\n', '            if [ "$fresh" = 1 ]; then fresh_preflight; else pilot_preflight; fi\n')
    source = replace(source, '            scratch="$(mktemp -d "$backup.tmp.XXXXXX")"', """            if [ "$fresh" = 1 ]; then
                safe /etc/owrt-remote
                mkdir -p /etc/owrt-remote || die 'cannot create transaction state'
            fi
            scratch="$(mktemp -d "$backup.tmp.XXXXXX")" """.rstrip())
    source = replace(source, '            : >"$scratch/snapshot.sha256"', """            : >"$scratch/snapshot.sha256"
            if [ "$fresh" = 1 ]; then
                : >"$scratch/files/.fresh"
                (cd "$scratch/files" && sha256sum .fresh) >"$scratch/snapshot.sha256"
            fi""")
    source = replace(source, '[ -n "$ROOT" ] || pilot_backup', """if [ "$fresh" = 1 ]; then
            rm -f "$backup/fresh-restored"
            echo 1 >"$backup/log-new"
            echo 0 >"$backup/log-running"
            store="$(sh "$stage/files/usr/sbin/owrt-remote" belt-boot-cache-dir)" || die 'no persistent cache'
            cache="$store/belt-xray.$(cat "$stage/fresh-core.sha256").gz"
            [ -e "$cache" ] || printf '%s\n' "$cache" >"$backup/new-cache"
            pilot_protected >"$backup/protected"
        else [ -n "$ROOT" ] || pilot_backup; fi""")
    source = replace(source, '[ -n "$ROOT" ] || pilot_stop_logs', 'if [ "$fresh" = 1 ]; then fresh_apply; else [ -n "$ROOT" ] || pilot_stop_logs; fi')
    source = replace(source, '        [ "$was_running" = 0 ] || OWRT_BELT_TRANSACTION_START=1 "$service" restart',
                     """        if [ "$fresh" = 1 ]; then
            "$service" enable && OWRT_BELT_TRANSACTION_START=1 "$service" start
        else [ "$was_running" = 0 ] || OWRT_BELT_TRANSACTION_START=1 "$service" restart; fi""")
    source = replace(source, '[ -n "$ROOT" ] || { sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore && pilot_restore; } || return 1',
                     '''if [ "$fresh" = 1 ]; then fresh_restore || return 1
    else [ -n "$ROOT" ] || { sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore && pilot_restore; } || return 1; fi''')
    source = replace(source, '[ -n "$ROOT" ] || pilot_restore_logs || return 1', '[ -n "$ROOT" ] || [ "$fresh" = 1 ] || pilot_restore_logs || return 1')
    source = replace(source, '            sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore || die',
                     '            [ "$fresh" = 1 ] || sh "$stage/files/usr/sbin/owrt-remote" belt-boot-restore || die')
    source = replace(source, '        matches || die \'installed files differ\'', """        matches || die 'installed files differ'
        if [ -z "$ROOT" ] && { [ "$(cat "$backup/log-new")" = 1 ] || [ "$(cat "$backup/log-running")" = 1 ]; }; then
            sh /usr/lib/owrt-remote/logs.sh event 'Router Orchestrator: подтверждены сборка агента, загрузочная копия Xray и оба канала' ok </dev/null ||
                die 'could not journal the verified trial'
        fi""")
    return source


def recovery_install_source(source):
    source = replace(source, 'safe "$backup"\n', """repair=0
if [ -z "$ROOT" ] && [ "$stage" = /root/.belt-mobile/bundle ] &&
    [ "$(cat /root/.belt-mobile/mode)" = recovery ]; then
    repair=1
    # Keep the original Fleet / mobile rollback snapshot on a same-build repair.
    read -r proof </root/.belt-mobile/recovery-id || exit 1
    case "$proof" in ''|*[!0-9a-f]*) exit 1 ;; esac
    [ "${#proof}" = 64 ] || exit 1
    backup="$backup-repair-$proof"
fi
safe "$backup"
""")
    source = replace(source, '[ "$action" = recover ] || { "$service" running',
                     '[ "$action" = recover ] || [ "$repair" = 1 ] || { "$service" running')
    source = replace(source, 'if matches; then', 'if [ "$repair" = 0 ] && matches; then')
    # A damaged historical device may have zero surviving managed files.
    # Include absence witnesses in the snapshot that rollback actually verifies.
    source = replace(source, '                else : >"$scratch/files/$path.missing";fi',
                     """                else
                    : >"$scratch/files/$path.missing"
                    (cd "$scratch/files" && sha256sum "$path.missing") >>"$scratch/snapshot.sha256"
                fi""")
    # Stop only the newly installed procd service before restoring damaged/missing
    # files. Never execute the damaged old init or agent for discovery or rollback.
    source = replace(source, '    if [ "$fresh" = 1 ]; then fresh_restore', """    if [ "$repair" = 1 ] || { [ -z "$ROOT" ] && [ "$was_running" = 0 ] && [ "$fresh" = 0 ] && [ "$stage" = /root/.belt-mobile/bundle ]; }; then
        ubus call service list '{"name":"owrt-remote"}' >"$lock/service-state" || return 1
        if jsonfilter -i "$lock/service-state" -e '@["owrt-remote"]' >/dev/null; then
            ubus call service delete '{"name":"owrt-remote"}' >/dev/null || return 1
        fi
        rm -f "$lock/service-state"
    fi
    if [ "$fresh" = 1 ]; then fresh_restore""")
    source = replace(source, 'if [ -L /etc/rc.d/.belt-S99owrt-remote ] && ! "$service" running',
                     'if [ "$repair" = 0 ] && [ -L /etc/rc.d/.belt-S99owrt-remote ] && ! "$service" running')
    source = replace(source, 'else [ "$was_running" = 0 ] || OWRT_BELT_TRANSACTION_START=1 "$service" restart; fi',
                     'elif [ "$repair" = 1 ] || { [ "${offline_core:-0}" = 1 ] && [ "$was_running" = 0 ]; }; then OWRT_BELT_TRANSACTION_START=1 "$service" start\n'
                     '        else [ "$was_running" = 0 ] || OWRT_BELT_TRANSACTION_START=1 "$service" restart; fi')
    return source


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    build(args.output.absolute(), args.key.absolute())
