"""Exercise the actual installer document at six widths in Chromium and native Safari."""
import argparse
from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import threading
import time
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vps"))
HUB = runpy.run_path(str(ROOT / "vps/owrt-remote-hub.py"))
PAGE = (ROOT / "vps/static/belt-install.html").read_text()
PAGE = (PAGE.replace("__STYLE__", HUB["BELT_PANEL_STYLE"]).replace("__CSRF__", "fixture")
        .replace("__XRAY_CSRF__", "xray-fixture").replace("__PRODUCT_VERSION__", HUB["PRODUCT_VERSION"]))
PAGE = HUB["inject_hub_appearance"]("/router-install/", PAGE.encode(), "text/html").decode()
WIDTHS = (320, 375, 390, 430, 768, 1280)
ROUTERS = (
    {"id": "test", "name": "Домашний 北 Étage", "online": False, "install_modes": ["migration", "recovery"],
     "install_reasons": {"fresh": "устройство уже зарегистрировано"}},
    {"id": "unregistered-" + "x" * 50, "name": "ОченьДлинноеИмя北" * 5, "awaiting_connection": True,
     "install_modes": ["fresh"], "install_reasons": {"migration": "карточка ещё не подключалась", "recovery": "карточка ещё не подключалась"}},
    {"id": "another", "name": "Гостевой", "online": True, "install_modes": ["migration"],
     "install_reasons": {"recovery": "индивидуальный токен ещё не подтверждён"}},
)


RESOURCES = {
    "ok": True, "cpu": {"percent": 12, "cores": 2},
    "memory": {"percent": 37, "used_bytes": 400_000_000, "total_bytes": 1_073_741_824},
    "disk": {"percent": 42, "used_bytes": 4_200_000_000, "free_bytes": 5_800_000_000, "total_bytes": 10_000_000_000},
}


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, body, mime="application/json", status=200):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # The suite deliberately navigates while a read is in flight.

    def do_GET(self):
        path = urlsplit(self.path)
        if path.path == "/api/router-updates":
            self.send({"ok": True, "routers": self.server.routers})
        elif path.path == "/dashboard":
            dashboard = HUB["dashboard_html"]
            profile = {"username": "owner", "is_owner": True, "can_add_router": True}
            with patch.dict(dashboard.__globals__, DOCKER_RUNTIME=True, load_auth=lambda: profile,
                            web_push_backend_status=lambda: {"ready": False}):
                self.send(dashboard(list(ROUTERS), "owner", auth_bootstrap=profile, vps_resources=RESOURCES), "text/html; charset=utf-8")
        elif path.path == "/api/vps/resources":
            self.send(RESOURCES)
        elif path.path == "/api/hub-update":
            self.send({"ok":True, "runtime":"docker", "current_version":"v126", "current_release":10})
        elif path.path.startswith("/api/"):
            self.send({"ok": False}, status=404)
        elif path.path == "/frame":
            width = int(parse_qs(path.query)["width"][0])
            assert width in WIDTHS
            self.send(f'<iframe id="wizard" title="Wizard" width="{width}" height="930" style="border:0" src="/router-install/"></iframe>',
                      "text/html; charset=utf-8")
        else:
            self.send(PAGE, "text/html; charset=utf-8")

    def do_POST(self):
        action = self.path.rsplit("/", 1)[-1]
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if action in {"preview", "apply"}:
            assert self.headers["X-Xray-Control-CSRF"] == "xray-fixture"
        else:
            assert self.headers["X-Router-Update-CSRF"] == "fixture"
        mode, rid = data.get("mode"), data.get("router_id")
        if action == "install-card":
            assert mode == "fresh" and data["request_id"] and data["name"]
            self.server.creates += 1
            self.server.routers.append({"id": data["id"], "name": data["name"], "awaiting_connection": True,
                                        "install_modes": ["fresh"], "install_reasons": {}})
            self.send({"ok": True, "id": data["id"]})
        elif action == "preview":
            self.send({"ok": True, "sha256": "a" * 64, "candidate_sha256": "b" * 64,
                       "summary": {"transport": "WSS/TLS", "path": "/owrt-ws/", "luci_port": 18080, "ssh_port": 19080}})
        elif action == "apply":
            self.send({"ok": False, "error": "HOLD"}, status=409)
        elif action == "install-check":
            if mode == "migration":
                time.sleep(.25)  # Deliberately stale after switching scenarios.
            checks = dict(card="ok", catalog="ok", adapter="ok", profile="unprepared" if mode == "fresh" else "ok")
            self.send({"ok": True, "checks": checks, "ready": mode != "fresh", "hold": True,
                       "reason": "устаревший результат миграции" if mode == "migration" else "",
                       "enrollment": self.server.enrollments.get(rid)})
        elif action == "install-state":
            self.send({"ok": True, "enrollment": self.server.enrollments.get(rid)})
        elif action == "install-diagnostics":
            self.send({"ok": True, "checks": {"Host key": "OK", "Аутентификация": "нет входа штатным ключом HUB"}})
        elif action == "invite":
            assert mode == "recovery" and rid == "test"
            self.server.invites += 1
            expires = int(time.time()) + (3 if self.server.short_invite else 850)
            self.server.enrollments[rid] = {"phase": "issued", "expires": expires, "mode": mode}
            self.send({"ok": True, "command": "example-install-command", "code": "demo-code", "expires": expires})
        elif action == "revoke":
            self.server.enrollments[rid] = {"phase": "cancelled", "expires": 0, "mode": mode}
            self.send({"ok": True})
        else:
            self.send_error(404)


SCRIPT = """
async (width, full) => {
 const by = id => document.getElementById(id);
 const visible = id => !by(id).hidden && !!by(id).getClientRects().length;
 const click = id => by(id).click();
 const value = (id, value, event='input') => {
   by(id).value=value; by(id).dispatchEvent(new Event(event));
 };
 const expect = (condition, name) => {if(!condition) throw Error(name);};
 async function wait(fn){for(let i=0;i<120;i++){if(fn())return;await new Promise(r=>setTimeout(r,40));}throw Error("timeout");}
 function layout(stage) {
   expect(window.innerWidth===width, 'wrong CSS viewport ' + window.innerWidth);
   expect(document.documentElement.scrollWidth<=width, stage + ' overflow');
   for(const node of document.querySelectorAll('button,a.btn,input,summary,select,textarea')) {
      if(!node.getClientRects().length) continue;
      expect(node.getBoundingClientRect().height>=44, stage+' touch target '+(node.id||node.tagName));
      if(node.matches('input,textarea,select')) expect(parseFloat(getComputedStyle(node).fontSize)>=16, stage+' input font');
   }
 }
 layout('scenario');
 expect(getComputedStyle(by('fresh')).textAlign==='left','scenario alignment');
 expect(suggestID('Роутер на кухне')==='router-na-kuhne','Russian transliteration');
 expect(suggestID('Домашний роутер')==='domashniy-router','Russian soft consonant');
 expect(suggestID('Роутер №2')==='router-2','number sign');
 expect(suggestID('Роутер №2')===suggestID('Роутер 2'),'deterministic collision');
 expect(suggestID('北')==='u5317' && suggestID('🎛')==='router','Unicode fallback');
 expect(suggestID('Щ'.repeat(80)).length===64,'long suggestion');
 click('fresh');
 await wait(()=>by('card').options.length===2);
 layout('card');
 expect(by('card').options[1].text.includes('Ожидает подключения'), 'pending card');
 value('name','Étage 北');
 expect(by('new-id').value.startsWith('etage-'),'Unicode ID');
 value('new-id','my-node');value('name','Дом'.repeat(25));
 expect(by('new-id').value==='my-node','editable ID');
 const existing=by('card').options[1].value;
 if(full) {
   click('create');click('create');
   await wait(()=>visible('step-3') && by('check').textContent.includes('Новая карточка'));
 } else {
   value('card',existing,'change');click('continue');
   await wait(()=>by('check').textContent.includes('Новая карточка'));
 }
 expect(by('issue').disabled && !by('revoke').getClientRects().length,'unprepared card blocks invitation');
 expect(by('hold').textContent.includes('защищены') &&
        by('hold-detail').textContent.includes('HOLD') &&
        !by('technical').open &&
        by('profile-explanation').textContent.includes('временно прервать связь'),'server protection explanation');
 expect(by('step-3').querySelector('.selectedMode').textContent.includes('Добавить новый'),'selected scenario');
 expect(!by('step-3').querySelector('.selectedCard').textContent.includes(existing),'technical ID hidden');
 by('technical').open=true;click('preview');await wait(()=>visible('profile-preview'));
 expect(!visible('apply') && by('profile-preview').textContent.includes('19080'),'preview without apply');
 click('diagnose');expect(by('checks').textContent.includes('появятся после установки'),'expected missing channels');
 layout('preparation');
 click('back-3');click('back-2');click('migration');
 value('filter','домашний');await wait(()=>by('card').options.length===2);
 value('card','test','change');click('continue');
 click('back-3');click('back-2');click('recovery');
 value('filter','гостевой');
 await wait(()=>visible('unavailable'));
 expect(by('choices').textContent.includes('нет доступных') && by('unavailable-list').textContent.includes('токен'),'unavailable reason');
 value('filter','北');await wait(()=>by('card').options.length===2);
 expect(by('card').options[1].value==='test','mode-specific search');
 value('card','test','change');click('continue');await wait(()=>!by('issue').disabled);
 await new Promise(r=>setTimeout(r,330));
 expect(!by('check-detail').textContent.includes('устаревший'),'stale migration check');
 expect(by('profile-explanation').textContent.includes('без изменения серверной конфигурации'),'ready profile explanation');
 by('technical').open=true;click('diagnose');await wait(()=>by('checks').textContent.includes('штатным ключом'));
 expect(by('checks').textContent.includes('Host keyOK'),'host key distinct from authentication');
 click('issue');click('issue');await wait(()=>visible('credentials') && visible('revoke'));
 expect(by('command').value==='example-install-command' && by('code').value==='demo-code','separate command and code');
 expect(!location.href.includes('demo-code')&&!Object.values(localStorage).some(x=>x.includes('demo-code')),'no stored secret');
 expect(by('timer').textContent.includes('Срок действия'),'timer');
 layout('invitation');
 click('result');await wait(()=>visible('step-4'));
 expect(by('phase').textContent.includes('Ожидаем запуска') && !by('status-checks').textContent.includes('Получены'),'no simulated progress');
 layout('result');
 click('back-4');
 if(full) {
   await wait(()=>!visible('credentials') && by('invitation-note').textContent.includes('истёк'));
 } else {
   await wait(()=>visible('revoke') && !by('review').disabled);
   click('revoke');await wait(()=>!visible('credentials') && !visible('revoke'));
 }
 return 'PASS';
}
"""


@contextmanager
def site():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.routers = list(ROUTERS)
    server.enrollments = {}
    server.short_invite = False
    server.creates = server.invites = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", server
    finally:
        server.shutdown()
        server.server_close()


def webdriver(url, fixture, safari):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    if safari:
        cmd, capabilities = ["/usr/bin/safaridriver", "-p", str(port)], {"browserName": "safari"}
    else:
        chrome = shutil.which("chromedriver") or str(Path(os.environ["CHROMEWEBDRIVER"]) / "chromedriver")
        cmd = [chrome, "--port=" + str(port)]
        capabilities = {"browserName": "chrome", "goog:chromeOptions": {"args":["--headless=new", "--no-sandbox"]}}
    proc = subprocess.Popen(cmd)

    def api(path, body=None, method=None):
        request = Request(f"http://127.0.0.1:{port}"+path, headers={"Content-Type": "application/json"},
                          data=json.dumps(body).encode() if body is not None else None, method=method)
        try:
            with urlopen(request, timeout=80) as response:
                return json.load(response)["value"]
        except HTTPError as exc:
            body = json.load(exc).get("value", {})
            raise RuntimeError(f"WebDriver {path.rsplit('/',1)[-1]} {exc.code}: "
                               f"{body.get('error', '')} {body.get('message', '')[:400]}") from None
    session = None
    try:
        for _ in range(60):
            try:
                if api("/status")["ready"]:
                    break
            except OSError:
                time.sleep(.25)
        for attempt in range(2 if safari else 1):
            try:
                session = "/session/" + api("/session", {"capabilities": {"alwaysMatch": capabilities}})["sessionId"]
                break
            except RuntimeError as error:
                if not safari or attempt or "session 500:" not in str(error):
                    raise
                print("Safari runner did not open the first automation session. Retrying once.", flush=True)
                time.sleep(3)
        for width in WIDTHS:
            fixture.enrollments.clear()
            fixture.routers = list(ROUTERS)
            fixture.short_invite = width == 390
            api(session + "/url", {"url": url + f"/frame?width={width}"})
            frame = api(session + "/element", {"using": "css selector", "value": "#wizard"})
            api(session + "/frame", {"id": frame})
            script = "const [width,full,done]=arguments;("+SCRIPT+")(width,full).then(done,e=>done(String(e)))"
            result = api(session + "/execute/async", {"script": script, "args": [width, fixture.short_invite]})
            assert result == "PASS", (width, result)
    finally:
        try:
            if session:
                api(session, method="DELETE")
        finally:
            proc.terminate()
            proc.wait(timeout=10)



def dashboard_stats(page, url):
    page.goto(url + "/dashboard")
    page.wait_for_function("window.hubDashboardNetwork")
    result = page.evaluate("""
    () => {
      const current = true;
      function counts() {
        renderRouterStats(window.ROUTERS);
        updateHubVantageDashboard(window.ROUTERS, window.ROUTERS);
        const statistics = ['online','offline','pending'].map(key =>
          Number(document.querySelector('#routerStats .statCard.'+key+' strong')?.textContent || 0));
        const map = document.querySelector('.hubNetwork').dataset;
        return [statistics, [Number(map.onlineCount),Number(map.offlineCount),Number(map.pendingCount)]];
      }
      const before = counts();
      routerStatusFilterValue = 'offline';
      const offline = filteredRouters().map(r => r.id);
      routerStatusFilterValue = 'pending';
      const pending = filteredRouters().map(r => r.id);
      const newcomer = window.ROUTERS.find(row => row.awaiting_connection);
      newcomer.awaiting_connection = false;
      newcomer.online = current;
      const after = counts();
      return {before, offline, pending, after, entry: !!document.querySelector('.hubInstallEntry')};
    }
    """)
    assert result == {"before": [[1, 1, 1], [1, 1, 1]], "offline": ["test"],
                      "pending": [ROUTERS[1]["id"]], "after": [[2, 1, 0], [2, 1, 0]], "entry": True}, result


def polish_dashboard(browser, url, screenshots):
    for theme in ("default", "winter", "lite"):
        context = browser.new_context()
        context.add_init_script(f"localStorage.setItem('owrtRemote:hubDesign', {json.dumps(theme)})")
        for width in (320, 390, 768, 1280, 1440, 1920, 2560):
            page = context.new_page()
            page.set_viewport_size({"width":width, "height":900})
            page.goto(url + "/dashboard")
            page.wait_for_function("document.querySelectorAll('.hubKpiRow .statCard').length === 7")
            if screenshots and width in (390, 1440):
                page.screenshot(path=screenshots / f"dashboard-{theme}-{width}.png", full_page=True)
                page.goto(url + "/router-install/")
                page.screenshot(path=screenshots / f"wizard-{theme}-{width}.png", full_page=True)
                page.goto(url + "/dashboard")
                page.wait_for_function("document.querySelectorAll('.hubKpiRow .statCard').length === 7")
            metrics = page.evaluate("""() => {
              const cards = [...document.querySelectorAll('.hubKpiRow .statCard')];
              const bounds = cards.map(el => el.getBoundingClientRect());
              const badge = document.querySelector('.status.pending');
              return {rows: new Set(bounds.map(b => b.top)).size,
                uniform: Math.max(...bounds.map(b => b.width)) - Math.min(...bounds.map(b => b.width)) < 1,
                height: Math.max(...bounds.map(b => b.height)) - Math.min(...bounds.map(b => b.height)),
                overflow: document.documentElement.scrollWidth > innerWidth,
                pending: badge && getComputedStyle(badge.querySelector('i')).animationName === 'none',
                waiting: document.querySelector('.card.pending .routerQuickMetrics').textContent.includes('Ожидает агента')};
            }""")
            assert not metrics["overflow"] and metrics["uniform"] and metrics["pending"] and metrics["waiting"], (theme, width, metrics)
            if width >= 1280:
                assert metrics["rows"] == 1 and metrics["height"] < 1, (theme, width, metrics)
            assert page.locator("#routerFormWrap").is_hidden()
            if width in (390, 1440):
                page.evaluate("document.getElementById('hubAddRouter').click()")
                page.locator("#routerForm").wait_for()
                assert page.locator('#routerForm input[name=name]').bounding_box()["height"] <= 48
                page.locator("#routerCsvToggle").click()
                page.locator("#routerCsvFile").wait_for()
                page.locator("#hubShellDialogClose").click()
                page.locator("#routerFormClose").click()
                assert page.locator("#routerFormWrap").is_hidden()
            page.close()
        context.close()
    print("PASS 7 KPI, manual form, CSV and Pending across all themes and desktop/mobile widths")

def chromium(url, fixture, screenshots):
    from playwright.sync_api import sync_playwright
    with sync_playwright() as tool:
        browser = tool.chromium.launch(executable_path=shutil.which("chromium") or shutil.which("google-chrome"))
        for width in WIDTHS:
            fixture.enrollments.clear()
            fixture.routers = list(ROUTERS)
            fixture.short_invite = width == 390
            page = browser.new_page(viewport={"width": width, "height": 844})
            page.goto(url + "/router-install/")
            assert page.evaluate("(args) => (" + SCRIPT + ")(...args)", [width, fixture.short_invite]) == "PASS", width
            page.close()
        dashboard = browser.new_page(viewport={"width": 390, "height": 844})
        dashboard_stats(dashboard, url)
        dashboard.close()
        if screenshots:
            fixture.enrollments.clear()
            fixture.routers = list(ROUTERS)
            fixture.short_invite = False
            screenshots.mkdir(parents=True, exist_ok=True)
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.goto(url + "/router-install/")
            page.screenshot(path=screenshots / "01-scenario.png", full_page=True)
            page.locator("#fresh").click()
            page.locator("#name").fill("Роутер на первом этаже · 北")
            page.screenshot(path=screenshots / "02-card.png", full_page=True)
            page.locator("#card").select_option(ROUTERS[1]["id"])
            page.locator("#continue").click()
            page.wait_for_function("document.getElementById('check').textContent.includes('Новая карточка')")
            page.screenshot(path=screenshots / "03-hold.png", full_page=True)
            page.locator("#back-3").click()
            page.locator("#back-2").click()
            page.locator("#recovery").click()
            page.locator("#card").select_option("test")
            page.locator("#continue").click()
            page.locator("#issue").click()
            page.locator("#credentials").wait_for()
            page.screenshot(path=screenshots / "04-invitation.png", full_page=True)
            page.locator("#result").click()
            page.wait_for_function("document.getElementById('phase').textContent.includes('Ожидаем запуска')")
            page.screenshot(path=screenshots / "05-result.png", full_page=True)
        polish_dashboard(browser, url, screenshots)
        browser.close()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--safari", action="store_true")
    cli.add_argument("--chrome-driver", action="store_true")
    cli.add_argument("--screenshots", type=Path)
    args = cli.parse_args()
    with site() as (url, fixture):
        if args.safari or args.chrome_driver:
            webdriver(url, fixture, args.safari)
        else:
            chromium(url, fixture, args.screenshots)
        assert fixture.creates == 1, fixture.creates
        assert fixture.invites == len(WIDTHS) + bool(args.screenshots), fixture.invites
    print("PASS installer Fresh, Migration, Recovery, HOLD, invitation expiry, duplicate clicks and widths", WIDTHS)
