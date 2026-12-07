"""Start two stock HUB containers with independent origins, state and trust."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker/hub"))
from belt_release import fingerprint


def run(*args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


PROBE = """
from urllib.request import urlopen
from pathlib import Path
import json, os, sqlite3
from belt_release import fingerprint, release_key, trust_pin
port = os.environ["OWRT_REMOTE_PORT"]
assert json.load(urlopen("http://127.0.0.1:" + port + "/health?panel-update=1",timeout=1))["ok"]
assert os.geteuid() == 23088
state = Path(os.environ["OWRT_REMOTE_STATE_DIR"])
assert fingerprint(release_key(state, 6)) == trust_pin(6)
with sqlite3.connect(state/"hub.db") as db:
    assert not db.execute("select 1 from belt_agent_token_migration").fetchone()
    epoch, = db.execute("select master_hash from ro_individual_epoch").fetchone()
print(trust_pin(6), epoch)
"""


def check(image):
    with tempfile.TemporaryDirectory() as temp, ExitStack() as cleanup:
        instances = []
        for i in (1, 2):
            site = Path(temp) / str(i)
            site.mkdir()
            private, public = site / "key", site / "public"
            run("openssl", "genpkey", "-algorithm", "Ed25519", "-out", private)
            run("openssl", "pkey", "-in", private, "-pubout", "-out", public)
            pin = fingerprint(public)
            expected = site / "pin"
            expected.write_text(pin)
            trust = site / "policy"
            run(
                sys.executable,
                "tools/ro_trust.py",
                "--store",
                trust,
                "init",
                "--public",
                public,
                "--pin-file",
                expected,
            )
            container = run(
                "docker",
                "run",
                "-d",
                "--network",
                "none",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--tmpfs",
                "/tmp:rw,size=32m",
                "--tmpfs",
                "/var/lib/owrt-remote:rw,size=64m,uid=23088,gid=23088,mode=0700",
                "--mount",
                f"type=bind,source={trust},target=/etc/router-orchestrator/trust,readonly",
                "-e",
                "RO_TRUST_DIR=/etc/router-orchestrator/trust",
                "-e",
                f"OWRT_REMOTE_PUBLIC_URL=https://hub-{i}.example.net",
                "-e",
                f"OWRT_REMOTE_PORT={8180+i}",
                image,
            )
            cleanup.callback(run, "docker", "rm", "-f", container)
            instances.append((container, pin))
        epochs = set()
        for container, expected in instances:
            for _ in range(25):
                try:
                    pin, epoch = run(
                        "docker", "exec", container, "python", "-c", PROBE, stderr=subprocess.DEVNULL
                    ).split()
                    break
                except subprocess.CalledProcessError:
                    time.sleep(1)
            else:
                raise RuntimeError("Independent HUB failed its native startup health and trust checks")
            if pin != expected or len(epoch) != 64 or epoch in epochs:
                raise ValueError("Installations have inconsistent trust or share a credential epoch")
            epochs.add(epoch)
    print("PASS independent health, read-only trust and native credential epochs on two HUBs")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("image")
    check(cli.parse_args().image)
