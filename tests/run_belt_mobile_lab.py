"""Drive the Owner-issued command in an isolated real OpenWrt/procd container."""
import hashlib
import json
import os
from pathlib import Path
import pty
import runpy
import select
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[1]
ROUTER = "openwrt/rootfs@sha256:46c12e45e9071aa5afb23ee0a1cda75e6a34f49eb0cf4f6fd171c6be2ce0162f"
IPK = "openwrt-xray_26.11.9-1_x86_64.ipk"
LAB_HOST = os.environ.get("RO_LAB_HOST", "127.0.0.1")
if LAB_HOST not in {"127.0.0.1", "lab-a.example.net", "lab-b.example.net"}:
    raise ValueError("Expected an isolated fixture name")
SEQ = json.loads((ROOT / "deploy/belt/release-input.json").read_text())["sequence"]
REV = "5" * 40


def run(*args, **kw):
    return subprocess.check_output(args, **kw).decode().strip()


def prep(root, private_dir, distribution=False):
    release = runpy.run_path(str(ROOT / "scripts/belt-release.py"))
    b = release["builder"]
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", root / "client")
    key = private_dir / "lab.key"
    run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", key)
    state = root / "state"
    state.mkdir()
    public = state / "belt-agent-public-key.pem"
    run("openssl", "pkey", "-in", key, "-pubout", "-out", public)
    pin = release["fingerprint"](public)
    pin_file=root/"offline-pin"
    pin_file.write_text(pin)
    trust=root/"trust"
    run(sys.executable, ROOT/"tools/ro_trust.py", "--store", trust, "init", "--public", public, "--pin-file", pin_file)
    new_key=private_dir/"next.key"
    next_public=root/"next.pem"
    run("openssl","genpkey","-algorithm","Ed25519","-out",new_key)
    run("openssl","pkey","-in",new_key,"-pubout","-out",next_public)
    run(sys.executable, ROOT/"tools/ro_trust.py", "--store", trust,"authorize","--public",next_public,
        "--since",str(SEQ+1),"--old-key",key,"--new-key",new_key,"--proof",root/"transition.json")
    (root/"installation-id").write_text(json.loads((trust/"epochs.json").read_text())["installation"])
    # Verify an actual forward manifest under the rotated key without committing another sequence.
    forward = root / "next-agent"
    b.prepare_bundle(forward, SEQ + 1, REV, signing_pin=release["fingerprint"](next_public))
    b.sign(new_key, forward / "local.manifest")
    stage = root / "agent"
    b.prepare_bundle(stage, SEQ, REV, signing_pin=pin)
    # The disposable native lab uses its own key and x86_64 OpenWrt image.
    # Docker's persistent root is overlay-on-overlay. Substitute only that
    # storage classification; the production mount and ABI gates stay intact.
    for path in stage.rglob("*"):
        if path.is_file() and not path.name.endswith(".sig"):
            raw = path.read_bytes()
            raw = raw.replace(b"aarch64_cortex-a53|mipsel_24kc)", b"aarch64_cortex-a53|mipsel_24kc|x86_64)")
            if path.name == "owrt-remote" and path.parent.name == "sbin":
                # The custom Xray core ships its own public CA roots. Add
                # only this lab's CA to each WSS outbound; still verify SAN.
                marker = br'\"allowInsecure\": false, \"alpn\"'
                assert marker in raw
                raw = raw.replace(marker, br'\"certificates\":[{\"certificateFile\":\"/lab/cert.pem\",\"usage\":\"verify\"}], ' + marker)
                raw = raw.replace(b"belt_pin=/etc/", b"xray_cache_dir() { echo /etc/owrt-remote/xray-cache; }\nbelt_pin=/etc/")
            path.write_bytes(raw)
    for name in ("router-update.manifest", "local.manifest"):
        path = stage / name
        lines = []
        for line in path.read_text().splitlines():
            if len(line.split()[0]) == 64:
                pieces = line.split()
                file = (stage / "files" if name.startswith("router-") else stage) / pieces[-1]
                line = hashlib.sha256(file.read_bytes()).hexdigest() + line[64:]
            lines.append(line)
        path.write_text("\n".join(lines) + "\n")
        b.sign(key, path)
    b.sign(key, stage / "mobile.sh")
    if distribution:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        public_stage = root / "public-stage"
        b.prepare_bundle(public_stage, SEQ, REV)
        version = public_stage / "public-install.sh"
        old = version.read_bytes()
        new = old.replace(b"aarch64_cortex-a53|mipsel_24kc)", b"aarch64_cortex-a53|mipsel_24kc|x86_64)")
        assert old != new
        version.write_bytes(new)
        manifest = public_stage / "local.manifest"
        manifest.write_text(manifest.read_text().replace(hashlib.sha256(old).hexdigest(),
                                                         hashlib.sha256(new).hexdigest()))
        signer = Ed25519PrivateKey.generate()
        public_pin = hashlib.sha256(signer.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()
        public_dir = root / "distribution"
        public_dir.mkdir()
        release["public_distribution"](public_stage, {"sequence": SEQ, "revision": REV}, signer, public_pin, public_dir)
        (public_dir / "pin").write_text(public_pin)
    release_dir = state / "belt-release"
    release_dir.mkdir()
    package = release_dir / "belt-agent.tar.gz"
    release["archive"](stage, package)
    meta = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
    meta.update(schema=1, sequence=SEQ, revision=REV, docker_image_id="sha256:" + "1" * 64,
                compatibility=release["COMPATIBILITY"], assets={n: {"size": 1, "sha256": "1" * 64} for n in release["ASSETS"]})
    meta["assets"][package.name] = release["file_info"](package)
    catalog = release_dir / "belt-release.json"
    catalog.write_text(json.dumps(meta))
    b.sign(key, catalog)
    run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-keyout", root / "tls.key", "-out", root / "cert.pem",
        "-subj", "/CN=localhost", "-addext", f"subjectAltName=IP:127.0.0.1,DNS:localhost,DNS:{LAB_HOST}", "-days", "1", stderr=subprocess.DEVNULL)
    (root / "legacy.py").write_bytes(subprocess.check_output(["git", "show", "7ff2cf43e2b400f1858d33a497110e2e161b4294:vps/owrt-remote-hub.py"], cwd=ROOT))
    archive = root / IPK
    if os.environ.get("BELT_TEST_NATIVE_IPK"):
        shutil.copyfile(os.environ["BELT_TEST_NATIVE_IPK"], archive)
    else:
        with urllib.request.urlopen("https://github.com/yichya/openwrt-xray/releases/download/v26.11.9/" + IPK, timeout=60) as response:
            archive.write_bytes(response.read(33554433))
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == "3ec12c6ca05b4abfecc9fb23dd2f3ed29bbfbf5a6507e9843cc7af6000d2b999"
    shutil.copy2(os.environ["BELT_AGENT_TEST_XRAY"], root / "xray")


def lab(image, interrupted=False, migration=False, recovery=False, distribution=False):
    migration = migration or recovery
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="belt-mobile-lab.")))
        private_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="ro-offline-signer.")))
        prep(root, private_dir, distribution)
        if migration:
            old = "8975bf62f7dde46980c5bfea1642e6238d916ded"
            for name in ("usr/sbin/owrt-remote", "etc/init.d/owrt-remote"):
                path = root / "legacy-router" / name
                path.parent.mkdir(parents=True)
                payload = subprocess.check_output(["git", "show", old + ":files/" + name], cwd=ROOT)
                # Same private HTTPS CA for this historical WSS generator.
                marker = br'\"allowInsecure\": false, \"alpn\"'
                if name.startswith("usr/"):
                    assert hashlib.sha256(payload).hexdigest() == "8aef149674645cc3bb24dae8b9d0a3ccb59ea065906616dba8f64398e390f8d2"
                    assert marker in payload
                    payload = payload.replace(marker, br'\"certificates\":[{\"certificateFile\":\"/lab/cert.pem\",\"usage\":\"verify\"}], ' + marker)
                path.write_bytes(payload)
                path.chmod(0o755)
        mounts = ["--env", "RO_TRUST_DIR=/lab/trust", "--env", "RO_LAB_HOST=" + LAB_HOST, "--env", "https_proxy=", "--env", "http_proxy=", "--env", "HTTP_PROXY=", "--env", "HTTPS_PROXY=", "-v", f"{root}:/lab:ro", "-v", f"{ROOT}:/src:ro"]
        helper = run("docker", "run", "-d", "--network", "none", "--user", "0:0", *mounts,
                     "--env", "BELT_LAB_MIGRATION=" + str(int(migration)),
                     "--env", "BELT_LAB_RECOVERY=" + str(int(recovery)),
                     "--env", "BELT_LAB_NO_REVERSE=" + str(int(interrupted)),
                     "--add-host", LAB_HOST + ":127.0.0.1", "--entrypoint", "sh", image, "-c", "cp -a /lab/state /tmp/state && OWRT_REMOTE_STATE_DIR=/tmp/state exec python /src/tests/belt_mobile_lab_hub.py")
        stack.callback(subprocess.run, ["docker", "rm", "-f", helper], stdout=subprocess.DEVNULL)
        # Copy isolated native TLS tools plus dynamic dependencies; the router
        # itself runs the firmware's uci, ubus, procd, rc.common and BusyBox.
        run("docker", "exec", helper, "sh", "-ec", """
            mkdir -p /tmp/toolbox
            for tool in /usr/bin/openssl /usr/bin/curl; do
                cp -L "$tool" /tmp/toolbox
                ldd "$tool" | awk '/=> \\//{print $3} /^\\s*\\/.*ld-linux/{print $1}' |
                    xargs -r -I '{}' cp -L '{}' /tmp/toolbox/
            done
            cp -L /lib64/ld-linux-x86-64.so.2 /tmp/toolbox/
        """)
        run("docker", "cp", helper + ":/tmp/toolbox", str(root / "toolbox"))
        if migration:
            for _ in range(25):
                if subprocess.run(["docker", "exec", helper, "test", "-s", "/tmp/legacy-uci"], capture_output=True).returncode == 0:
                    break
                time.sleep(.25)
            else:
                subprocess.run(["docker", "logs", "--tail", "12", helper])
                raise RuntimeError("HUB could not prepare historical fixture")
            run("docker", "cp", helper + ":/tmp/legacy-uci", str(root / "legacy-uci"))
        router = run("docker", "run", "-d", "--network", f"container:{helper}", *mounts,
                     "--tmpfs", "/tmp:rw,exec,size=256m,mode=1777", "--env", "BELT_LAB_NO_SSH=" + str(int(interrupted)), "--entrypoint", "/bin/ash", ROUTER, "-ec", """
            unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
            printf '127.0.0.1 %s\n' "$RO_LAB_HOST" >> /etc/hosts
            mkdir -p /var/run/ubus /var/lock /root/.belt-mobile
            for tool in openssl curl; do
                rm -f /usr/bin/$tool
                printf '#!/bin/sh\nexport CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt\nexec /lab/toolbox/ld-linux-x86-64.so.2 --library-path /lab/toolbox /lab/toolbox/%s "$@"\n' "$tool" >"/usr/bin/$tool"
                chmod 755 "/usr/bin/$tool"
            done
            cat /lab/cert.pem >>/etc/ssl/certs/ca-certificates.crt
            cp /lab/*.ipk /root/.belt-mobile/
            /sbin/ubusd &
            /sbin/procd -S &
            for i in $(seq 1 20); do ubus list service | grep -q service && break; sleep 1; done
            if [ -f /lab/legacy-uci ] && [ ! -e /etc/config/owrtremote ]; then
                cp -a /lab/legacy-router/. /
                cp /lab/legacy-uci /etc/config/owrtremote
                chmod 600 /etc/config/owrtremote
                mkdir -p /tmp/owrt-xray /etc/owrt-remote
                cp /lab/xray /tmp/owrt-xray/xray
                /etc/init.d/owrt-remote enable
            fi
            mkdir -p /etc/dropbear
            key=/etc/dropbear/dropbear_ed25519_host_key
            [ -s "$key" ] || dropbearkey -t ed25519 -f "$key" >/dev/null 2>&1
            cp /lab/client.pub /etc/dropbear/authorized_keys
            chmod 600 /etc/dropbear/authorized_keys
            if [ "$BELT_LAB_NO_SSH" = 0 ]; then
                (
                    if [ -f /lab/legacy-uci ] && [ ! -s /usr/share/owrt-remote/belt-agent-build ]; then
                        until [ -e /tmp/owrt-remote-panel-update/lock/belt-trial ]; do sleep 1; done
                    fi
                    exec dropbear -F -s -p 127.0.0.1:19081 -r "$key"
                ) >/tmp/dropbear-test.log 2>&1 &
            fi
            /etc/init.d/log start
            logger -t belt-mobile-lab "OpenWrt cold start"
            [ ! -x /etc/rc.d/S96owrt-remote-belt-recover ] || /etc/rc.d/S96owrt-remote-belt-recover start
            [ ! -x /etc/rc.d/S98owrt-remote-logs ] || /etc/rc.d/S98owrt-remote-logs start
            [ ! -x /etc/rc.d/S99owrt-remote ] || /etc/rc.d/S99owrt-remote start
            touch /tmp/lab-ready
            exec sleep 3600
        """)
        stack.callback(subprocess.run, ["docker", "rm", "-f", router], stdout=subprocess.DEVNULL)
        def router_cmd(script):
            return run("docker", "exec", router, "/bin/ash", "-ec", script)
        try:
            for _ in range(35):
                if subprocess.run(["docker", "exec", router, "test", "-f", "/tmp/lab-ready"], capture_output=True).returncode == 0:
                    break
                time.sleep(1)
            protected = "for f in /etc/config/network /etc/config/firewall /etc/config/podkop; do if [ -f $f ]; then sha256sum $f; else echo absent-$f; fi; done"
            original = router_cmd(protected)
            if distribution:
                router_cmd('''mv /usr/bin/curl /usr/bin/curl-real
                    cat >/usr/bin/curl <<'SH'
#!/bin/ash
for final; do :; done
case "$final" in
  https://github.com/indie-master/luci-app-owrt-remote/releases/download/router-orchestrator-public-*/*|https://github.com/indie-master/router-orchestrator/releases/download/router-orchestrator-public-*/*)
    while [ "$#" -gt 1 ]; do
        if [ "$1" = -o ]; then dest="$2"; shift; fi
        shift
    done
    exec cp "/lab/distribution/${final##*/}" "$dest" ;;
  *) exec /usr/bin/curl-real "$@" ;;
esac
SH
                    chmod 755 /usr/bin/curl
                    ! sh /lab/distribution/public-install.sh "$(printf '%064d' 0)"
                    test ! -e /usr/bin/ro
                    pin=$(cat /lab/distribution/pin)
                    sh /lab/distribution/public-install.sh "$pin"
                    sh /lab/distribution/public-install.sh "$pin"
                    test ! -e /etc/config/owrtremote
                    test ! -e /tmp/owrt-xray/xray
                    test ! -e /etc/owrt-remote/belt-agent-public-key.pem
                    test ! -e /etc/owrt-remote/belt-pending-stage
                    ro status | grep -q 'Агент не настроен'
                    mv /usr/bin/curl-real /usr/bin/curl
                ''')
                assert original == router_cmd(protected)
                print("PASS signed public bootstrap, unconfigured installation and repeat", flush=True)
            if migration:
                router_cmd("owrt-remote heartbeat >/dev/null && test ! -e /usr/share/owrt-remote/panel-version && test ! -e /etc/init.d/owrt-remote-logs")
                old_core = router_cmd("sha256sum /tmp/owrt-xray/xray /etc/xray/owrt-remote-client.json")
            if recovery:
                router_cmd("""set -e
                    /etc/init.d/owrt-remote stop
                    mkdir -p /etc/owrt-remote/xray-cache
                    sha=$(sha256sum /tmp/owrt-xray/xray | cut -d' ' -f1)
                    size=$(wc -c </tmp/owrt-xray/xray)
                    printf '%s %s /tmp/owrt-xray/xray\n' "$sha" "$size" >/etc/owrt-remote/belt-xray-boot.identity
                    gzip -c /tmp/owrt-xray/xray >"/etc/owrt-remote/xray-cache/belt-xray.$sha.gz"
                    rm /usr/sbin/owrt-remote /etc/rc.d/S99owrt-remote /etc/init.d/owrt-remote /tmp/owrt-xray/xray
                """)
            if recovery:
                saved_uci = router_cmd("sha256sum /etc/config/owrtremote")
            if migration:
                run("docker", "exec", helper, "env", "OWRT_REMOTE_STATE_DIR=/tmp/state",
                    "python", "/src/tests/belt_mobile_lab_hub.py", "offline")
            cmd = "export RO_INSTALL_DETACH=1; unset https_proxy http_proxy HTTPS_PROXY HTTP_PROXY; " + run("docker", "exec", helper, "cat", "/tmp/command")
            code = run("docker", "exec", helper, "cat", "/tmp/invitation")
            master, slave = pty.openpty()
            try:
                proc = subprocess.Popen(["docker", "exec", "-it", router, "ash", "-c", cmd], stdin=slave, stdout=slave, stderr=slave)
                out = b""
                sent = False
                deadline = time.monotonic() + 85
                while proc.poll() is None and time.monotonic() < deadline:
                    if select.select([master], [], [], .25)[0]:
                        out += os.read(master, 8192)
                        if not sent and 'код Owner'.encode() in out:
                            os.write(master, (code + "\n").encode())
                            sent = True
                if proc.poll() is None:
                    proc.kill()
                if proc.wait() or not sent:
                    raise RuntimeError("bootstrap failed: " + out.decode(errors="replace").replace(code, "[redacted]")[-1800:])
            finally:
                os.close(master)
                os.close(slave)
            # Original PTY is closed while the transaction is running.
            if interrupted:
                # Cut power mid-trial while the SSH channel fixture is offline.
                for _ in range(100):
                    if router_cmd("if [ -f /tmp/owrt-remote-panel-update/lock/belt-awaiting ]; then echo trial; fi") == "trial":
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("interruption test never reached a running trial")
                run("docker", "kill", router)
                run("docker", "start", router)
                backup = f"/etc/owrt-remote/belt-fork-{SEQ}-backup"
                settled = "test ! -e /etc/owrt-remote/belt-pending-stage && test ! -e /usr/sbin/owrt-remote"
                if not recovery:
                    settled += f" && test -f {backup}/fresh-restored"
                for _ in range(60):
                    if router_cmd(f"if {settled}; then echo restored; fi") == "restored":
                        break
                    time.sleep(1)
                else:
                    raise RuntimeError("early recovery did not restore the previous device state")
                router_cmd("test ! -e /etc/init.d/owrt-remote && test ! -L /etc/rc.d/S99owrt-remote")
                if recovery:
                    assert saved_uci == router_cmd("sha256sum /etc/config/owrtremote")
                    assert old_core == router_cmd("sha256sum /tmp/owrt-xray/xray /etc/xray/owrt-remote-client.json")
                else:
                    router_cmd("test ! -e /etc/config/owrtremote && test ! -e /etc/owrt-remote/web.key && test ! -e /tmp/owrt-xray/xray && test ! -e /etc/owrt-remote/belt-agent-public-key.pem")
                assert original == router_cmd(protected)
                print("PASS", "offline Recovery" if recovery else "Fresh", "power loss; early boot restored previous files and protected configuration", flush=True)
                return
            for _ in range(150):
                result = router_cmd("cat /root/.belt-mobile/result")
                if result.startswith("PASS"):
                    break
                if result.startswith("HOLD"):
                    raise RuntimeError(result)
                time.sleep(2)
            else:
                raise RuntimeError("no post-install acceptance")
            if not migration:
                metadata = router_cmd("test -s /etc/owrt-remote/web.key && ls -ldn /etc/owrt-remote/web.key").split()
                assert metadata[0] == "-rw-------" and metadata[2] == "0", "unsafe local panel key"
            assert "PASS" in router_cmd(cmd)
            raw = router_cmd("sha256sum /tmp/owrt-xray/xray /etc/config/owrtremote /etc/xray/owrt-remote-client.json")
            if migration:
                assert old_core == router_cmd("sha256sum /tmp/owrt-xray/xray /etc/xray/owrt-remote-client.json")
                router_cmd("test -x /etc/init.d/owrt-remote-logs")
            for cycle in (1, 2):
                router_cmd("touch /tmp/cold-marker")
                before = int(time.time())
                run("docker", "restart", router)
                event = f"Router Orchestrator lab verified cold boot {cycle}"
                recorded = False
                for _ in range(90):
                    runtime = subprocess.run(["docker", "exec", router, "owrt-remote", "belt-boot-check"], capture_output=True)
                    if runtime.returncode == 0:
                        if not recorded:
                            router_cmd(f"sh /usr/lib/owrt-remote/logs.sh event '{event}' ok </dev/null")
                            recorded = True
                        subprocess.run(["docker", "exec", router, "owrt-remote", "heartbeat"], capture_output=True)
                        subprocess.run(["docker", "exec", router, "owrt-remote", "logs-sync"], capture_output=True)
                        proof = subprocess.run(["docker", "exec", helper, "env", "OWRT_REMOTE_STATE_DIR=/tmp/state",
                                                "python", "/src/tests/belt_mobile_lab_hub.py", "proof", str(before), event],
                                               capture_output=True)
                        if proof.returncode == 0:
                            break
                    time.sleep(1)
                else:
                    raise RuntimeError("cold-boot procd identity, heartbeat or reverse channels not restored")
                router_cmd("test ! -e /tmp/cold-marker")
                assert raw == router_cmd("sha256sum /tmp/owrt-xray/xray /etc/config/owrtremote /etc/xray/owrt-remote-client.json")
                assert original == router_cmd(protected)
            if not migration:
                router_cmd("""set -eu
                    proof=/lab/transition.json
                    public=/lab/next.pem
                    id=$(cat /lab/installation-id)
                    key=/etc/owrt-remote/belt-agent-public-key.pem
                    old=$(sha256sum "$key")
                    for action in check apply apply undo; do
                        sh /src/tools/ro_rotate_agent_key.sh "$action" "$proof" "$public" "$id" >/dev/null
                        if [ "$action" = apply ]; then
                            cmp "$key" "$public"
                            cd /lab/next-agent
                            openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in local.manifest -sigfile local.manifest.sig >/dev/null
                            grep -Fqx "$(sha256sum install.sh | awk '{print $1}')  install.sh" local.manifest
                        fi
                    done
                    test "$old" = "$(sha256sum "$key")"
                """)
                print("PASS two-signature key rotation, retry and undo at unchanged sequence", flush=True)
            print("PASS mobile", "historical migration" if migration and not recovery else "offline recovery" if recovery else "fresh", "detached install, signed confirmation, logs and two cold boots", flush=True)
        except Exception:
            subprocess.run(["docker", "exec", router, "ash", "-c",
                "unset https_proxy http_proxy; wget -O /dev/null https://127.0.0.1:18446/health; curl -sS https://127.0.0.1:18446/health; ubus list service"])
            subprocess.run(["docker", "logs", "--tail", "18", helper])
            subprocess.run(["docker", "logs", "--tail", "15", router])
            subprocess.run(["docker", "exec", router, "tail", "-30", "/root/.belt-mobile/worker.log"])
            raise


if __name__ == "__main__":
    lab(sys.argv[1], "--interrupt" in sys.argv[2:], "--migrate" in sys.argv[2:],
        "--recover" in sys.argv[2:], "--distribution" in sys.argv[2:])
