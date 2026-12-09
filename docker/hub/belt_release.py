"""Router Orchestrator release catalogue verification for the Docker and agent update paths."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

REPOSITORY_ID = 1410112636
REPOSITORIES = ("indie-master/luci-app-owrt-remote", "indie-master/router-orchestrator")
FORK = os.environ.get("RO_RELEASE_REPOSITORY", os.environ.get("GITHUB_REPOSITORY", REPOSITORIES[0]))
if FORK not in REPOSITORIES:
    raise ValueError("Unexpected Router Orchestrator repository")
PIN_TEMPLATE = "@RO_TRUST_SHA256@"


def policy_pin(sequence=None):
    value = os.environ.get("RO_TRUST_DIR")
    if value is None:
        return None
    directory = Path(value)
    policy = json.loads((directory/"epochs.json").read_bytes())
    epochs = policy["epochs"]
    if (not re.fullmatch(r"[a-f0-9]{32}", policy["installation"]) or not epochs
            or epochs[0]["since"] != 1
            or any(type(e["since"]) is not int or not 1 <= e["since"] <= 999999999
                   or not re.fullmatch(r"[a-f0-9]{64}", e["pin"]) for e in epochs)
            or [e["since"] for e in epochs] != sorted({e["since"] for e in epochs})
            or len(epochs) != len({e["pin"] for e in epochs})):
        raise ValueError("Invalid installation trust epochs")
    return next(e["pin"] for e in reversed(epochs) if sequence is None or sequence>=e["since"])


def release_key(state, sequence=None):
    pin = policy_pin(sequence)
    return Path(os.environ["RO_TRUST_DIR"])/(pin+".pem") if pin else state/"belt-agent-public-key.pem"


def trust_pin(sequence=None):
    """Deployment policy, supplied independently of the downloaded release and writable HUB state."""
    expected = policy_pin(sequence) or os.environ.get("RO_TRUST_SHA256")
    if expected is None:
        try:
            expected = Path("/etc/router-orchestrator/trust.sha256").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError) as exc:
            raise ValueError("Missing or unreadable installation signing key pin") from exc
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("Invalid installation signing key pin")
    return expected

ASSETS = {"belt-agent.tar.gz": 16 * 1024**2, "belt-hub.tar.gz": 512 * 1024**2, "host-requirements.json": 16384}
COMPATIBILITY = {"package_format": 1, "hub_protocol": 1, "hub_platform": "linux/amd64",
                 "openwrt": ["23.05", "24.10"], "rollback": "local-checkpoint"}


def parse(raw):
    if len(raw) > 16384:
        raise ValueError("Release catalogue exceeds size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Invalid Router Orchestrator catalogue")
    required = {"schema", "sequence", "upstream_version", "upstream_release", "upstream_tag",
                "upstream_commit", "channel", "revision", "docker_image_id", "compatibility", "assets"}
    if data.keys() != required or type(data["schema"]) is not int or data["schema"] != 1:
        raise ValueError("Unsupported Router Orchestrator catalogue schema")
    for field in ("sequence", "upstream_version", "upstream_release"):
        if type(data[field]) is not int or not 1 <= data[field] <= 999999999:
            raise ValueError(f"Invalid {field}")
    if data["upstream_tag"] != f'v{data["upstream_version"]}-r{data["upstream_release"]}':
        raise ValueError("Upstream tag differs from release version")
    for field in ("upstream_commit", "revision"):
        if not isinstance(data[field], str) or not re.fullmatch(r"[a-f0-9]{40}", data[field]):
            raise ValueError(f"Invalid {field}")
    if not isinstance(data["docker_image_id"], str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", data["docker_image_id"]):
        raise ValueError("Invalid Docker image identity")
    if data["channel"] != "stable" or data["compatibility"] != COMPATIBILITY:
        raise ValueError("Incompatible Router Orchestrator release")
    if not isinstance(data["assets"], dict) or data["assets"].keys() != ASSETS.keys():
        raise ValueError("Unexpected Router Orchestrator asset inventory")
    for name, item in data["assets"].items():
        if (not isinstance(item, dict) or item.keys() != {"size", "sha256"}
                or type(item["size"]) is not int or not 1 <= item["size"] <= ASSETS[name]
                or not isinstance(item["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])):
            raise ValueError(f"Invalid asset {name}")
    return data


def fingerprint(key):
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER"], timeout=10)
    return hashlib.sha256(der).hexdigest()


def verify(raw, signature, key, *, minimum=0, previous_digest=None, expected_key=None):
    data = parse(raw)
    if expected_key is None:
        expected_key = trust_pin(data["sequence"])
        if os.environ.get("RO_TRUST_DIR"):
            key = release_key(key.parent, data["sequence"])
    key_bytes = key.read_bytes()
    if len(signature) != 64:
        raise ValueError("Unexpected Router Orchestrator signing key or signature")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        with tempfile.TemporaryDirectory() as temp:
            message, signed, public_file = (Path(temp) / name for name in ("message", "signature", "public.pem"))
            public_file.write_bytes(key_bytes)
            if fingerprint(public_file) != expected_key:
                raise ValueError("Unexpected Router Orchestrator signing key or signature")
            message.write_bytes(raw)
            signed.write_bytes(signature)
            args = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_file),
                    "-rawin", "-in", str(message), "-sigfile", str(signed)]
            if subprocess.run(args, capture_output=True, timeout=10).returncode:
                raise ValueError("Invalid Router Orchestrator catalogue signature")
    else:
        public = load_pem_public_key(key_bytes)
        if not isinstance(public, Ed25519PublicKey):
            raise ValueError("Unexpected Router Orchestrator public key type")
        if hashlib.sha256(public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest() != expected_key:
            raise ValueError("Unexpected Router Orchestrator signing key or signature")
        try:
            public.verify(signature, raw)
        except InvalidSignature:
            raise ValueError("Invalid Router Orchestrator catalogue signature") from None
    digest = hashlib.sha256(raw).hexdigest()
    if data["sequence"] < minimum or (data["sequence"] == minimum and previous_digest not in (None, digest)):
        raise ValueError("Router Orchestrator release sequence was rolled back or reused")
    return data


def file_info(path):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Expected regular asset {path.name}")
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    return {"size": size, "sha256": digest.hexdigest()}


def verify_asset(data, path):
    if data["assets"].get(path.name) != file_info(path):
        raise ValueError(f"Router Orchestrator asset differs from the signed catalogue: {path.name}")


def release_tag(sequence):
    if type(sequence) is not int or not 1 <= sequence <= 999999999:
        raise ValueError("Invalid catalogue sequence")
    prefix = "belt" if sequence < 6 else "router-orchestrator"
    return f"{prefix}-{sequence}"


def release_url(sequence, filename):
    tag = release_tag(sequence)
    if filename not in (
            *ASSETS, "belt-release.json", "belt-release.json.sig"):
        raise ValueError("Invalid Router Orchestrator release asset")
    return f"https://github.com/{FORK}/releases/download/{tag}/{filename}"
