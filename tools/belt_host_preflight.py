#!/usr/bin/env python3
"""Read-only Router Orchestrator host dependency report. Runs with the Ubuntu 20.04 system Python."""
import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ROOT / "deploy/belt/host-requirements.json"
VERSION = re.compile(r"(?<![A-Za-z0-9])v?([0-9]+(?:\.[0-9]+){0,3})(?=[^0-9]|$)")
COMMANDS = {
    "docker": ("docker", "version", "--format", "{{.Server.Version}}"),
    "compose": ("docker", "compose", "version", "--short"),
    "containerd": ("containerd", "--version"),
    "systemd": ("systemctl", "--version"),
    "openssl": ("openssl", "version"),
    "ssh": ("ssh", "-V"),
}


def read_system(path):
    values = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key] = value.strip("\"'")
    return values


def run(argv, *, lines=False):
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        if proc.returncode:
            return ""
        value = proc.stdout or proc.stderr
        return value if lines else value.splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return ""


def version_ok(value, expected):
    value = value.lstrip("v")
    found = VERSION.search(value.replace("OpenSSH_", ""))
    def parts(entry):
        return tuple(int(item) for item in entry.split(".")) + (0,) * (4 - len(entry.split(".")))
    return bool(found and parts(found[1]) >= parts(expected))


def report(policy, release, architecture, root):
    identified = release.get("VERSION_ID")
    codename = policy["ubuntu"].get(identified)
    dependencies = {}
    blockers = []
    detected = {"python": platform.python_version()}
    detected.update({key: run(cmd) for key, cmd in COMMANDS.items()})
    for key, expected in policy["runtime"].items():
        ok = version_ok(detected[key], expected)
        dependencies[key] = {"observed": detected[key], "minimum": expected, "ok": ok}
        if not ok:
            blockers.append(key)
    if not version_ok(detected["openssl"], "3.0"):
        ed25519 = run((sys.executable, "-c", "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey; "
                       "k=Ed25519PrivateKey.generate(); k.public_key().verify(k.sign(b'probe'), b'probe'); print('ok')")) == "ok"
        dependencies["ed25519"] = {"ok": ed25519, "source": "python3-cryptography"}
        if not ed25519:
            blockers.append("python3-cryptography (Ed25519 on OpenSSL 1.1)")
    if release.get("ID") != "ubuntu" or not codename or release.get("VERSION_CODENAME") != codename:
        blockers.append("unsupported-host")
    if architecture not in policy["probe_architectures"]:
        blockers.append("unsupported-architecture")
    missing = [tool for tool in policy["commands"] if not shutil.which(tool)]
    blockers.extend(missing)
    ca = root / policy["ca_bundle"].lstrip("/")
    if not ca.is_file():
        blockers.append("ca-certificates")
    policy_lines = run(("apt-cache", "policy", "openssl"), lines=True)
    candidate = re.search(r"Candidate: ([^\s]+)", policy_lines)
    apt_available = bool(candidate and candidate[1] != "(none)")
    mount = root / policy["adapter_socket"].lstrip("/")
    socket_ok = mount.exists() and stat.S_ISSOCK(mount.stat().st_mode)
    return {"os": identified, "codename": codename, "architecture": architecture,
            "dependencies": dependencies, "adapter_socket": socket_ok, "apt_candidate_available": apt_available,
            "blockers": blockers, "actions_applied": []}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identify-only", action="store_true", help="Inspect userspace without requiring a Docker daemon")
    args = parser.parse_args()
    policy = json.loads(REQUIREMENTS.read_text())
    root = Path("/")
    release = read_system(root / "etc/os-release")
    arch = run(("dpkg", "--print-architecture")) or platform.machine()
    result = report(policy, release, arch, root)
    print(json.dumps(result, indent=2))
    if args.identify_only:
        return int(any(item.startswith("unsupported-") for item in result["blockers"]))
    return int(bool(result["blockers"]))


if __name__ == "__main__":
    sys.exit(main())
