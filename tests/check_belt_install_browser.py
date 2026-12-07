"""Exercise the actual installer document with the native Safari WebDriver."""
import ast
from contextlib import contextmanager
import http.server
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "vps/static/belt-install.html").read_text()
HUB = ast.parse((ROOT / "vps/owrt-remote-hub.py").read_text())
STYLE = next(ast.literal_eval(n.value) for n in HUB.body if isinstance(n, ast.Assign)
             and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "BELT_PANEL_STYLE")


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, body, mime="application/json"):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/api/router-updates":
            self.send({"ok": True, "routers": [{"id": "test", "name": "Домашний", "install_modes": ["migration", "recovery"]}]})
        else:
            self.send(PAGE.replace("__STYLE__", STYLE).replace("__CSRF__", "fixture"), "text/html; charset=utf-8")

    def do_POST(self):
        assert self.headers["X-Router-Update-CSRF"] == "fixture"
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert data["mode"] == "recovery" and data["router_id"] == "test"
        action = self.path.rsplit("/", 1)[-1]
        if action == "issue" or action == "invite":
            self.server.phase = "issued"
            self.send({"ok": True, "command": "verified-command", "code": "private-fixture"})
        elif action == "revoke":
            self.server.phase = "cancelled"
            self.send({"ok": True})
        elif action == "install-check":
            self.send({"ok": True, "hold": True, "ready": True, "sequence": 5})
        elif action == "install-state":
            self.send({"ok": True, "enrollment": {"phase": self.server.phase, "expires": int(time.time()) + 850}})
        else:
            self.send_error(404)


SCRIPT = """
async () => {
 const by=id=>document.getElementById(id);
 async function wait(fn){for(let i=0;i<100;i++){if(fn())return;await new Promise(r=>setTimeout(r,40));}throw Error("timeout");}
 by('name').value='Étage 北';by('name').dispatchEvent(new Event('input'));
 if(!by('new-id').value.startsWith('etage-'))throw Error('Unicode ID');
 by('new-id').value='my-node';by('new-id').dispatchEvent(new Event('input'));
 by('name').value='Дом';by('name').dispatchEvent(new Event('input'));
 if(by('new-id').value!=='my-node')throw Error('edited ID');
 by('mode').value='recovery';by('mode').dispatchEvent(new Event('change'));
 await wait(()=>by('card').options.length===2);
 by('filter').value='дом';by('filter').dispatchEvent(new Event('input'));
 by('card').value='test';by('card').dispatchEvent(new Event('change'));
 by('review').click();await wait(()=>!by('issue').disabled);
 by('issue').click();await wait(()=>!by('revoke').disabled && !by('credentials').hidden);
 if(by('command').value!=='verified-command'||by('code').value!=='private-fixture'||!by('timer').textContent)throw Error('invite');
 if(document.documentElement.scrollWidth>window.innerWidth)throw Error('horizontal overflow');
 by('revoke').click();await wait(()=>by('credentials').hidden && by('phase').textContent.includes('отозвано'));
 return 'PASS';
}
"""


@contextmanager
def site():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.phase = ""
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/router-install/"
    finally:
        server.shutdown()
        server.server_close()


def safari(url):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    proc = subprocess.Popen(["/usr/bin/safaridriver", "-p", str(port)])
    def api(path, body=None, method=None):
        request = Request(f"http://127.0.0.1:{port}"+path, headers={"Content-Type": "application/json"},
                          data=json.dumps(body).encode() if body is not None else None, method=method)
        with urlopen(request, timeout=40) as response:
            return json.load(response)["value"]
    session = None
    try:
        for _ in range(60):
            try:
                if api("/status")["ready"]:
                    break
            except OSError:
                time.sleep(.25)
        session = "/session/" + api("/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}})["sessionId"]
        api(session + "/window/rect", {"width": 430, "height": 840})
        api(session + "/url", {"url": url})
        result = api(session + "/execute/async", {"script": "const done=arguments[0];("+SCRIPT+")().then(done,e=>done(String(e)))", "args": []})
        assert result == "PASS", result
    finally:
        try:
            if session:
                api(session, method="DELETE")
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == "__main__":
    with site() as url:
        if sys.argv[1:] == ["--safari"]:
            safari(url)
        else:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as tool:
                browser = tool.chromium.launch(executable_path="/usr/bin/chromium")
                page = browser.new_page(viewport={"width": 390, "height": 844})
                page.goto(url)
                assert page.evaluate(SCRIPT) == "PASS"
                browser.close()
        print("PASS installer search, Recovery invitation, separate secret, expiration display, revoke and viewport")
