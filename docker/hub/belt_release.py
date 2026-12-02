"""Belt release catalogue verification for the Docker and agent update paths."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

FORK = "indie-master/luci-app-owrt-remote"
KEY_FINGERPRINT = "07ae393c94175269659562909b80c4a942ea29e207c948f6e15eeb8458bec506"
ASSETS = {"belt-agent.tar.gz": 16 * 1024**2, "belt-hub.tar.gz": 512 * 1024**2, "host-requirements.json": 16384}
COMPATIBILITY = {"package_format": 1, "hub_protocol": 1, "hub_platform": "linux/amd64",
                 "openwrt": ["23.05", "24.10"], "rollback": "local-checkpoint"}


def parse(raw):
    if len(raw) > 16384:
        raise ValueError("Release catalogue exceeds size limit")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Invalid Belt catalogue")
    required = {"schema", "sequence", "upstream_version", "upstream_release", "upstream_tag",
                "upstream_commit", "channel", "revision", "docker_image_id", "compatibility", "assets"}
    if data.keys() != required or type(data["schema"]) is not int or data["schema"] != 1:
        raise ValueError("Unsupported Belt catalogue schema")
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
        raise ValueError("Incompatible Belt release")
    if not isinstance(data["assets"], dict) or data["assets"].keys() != ASSETS.keys():
        raise ValueError("Unexpected Belt asset inventory")
    for name, item in data["assets"].items():
        if (not isinstance(item, dict) or item.keys() != {"size", "sha256"}
                or type(item["size"]) is not int or not 1 <= item["size"] <= ASSETS[name]
                or not isinstance(item["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", item["sha256"])):
            raise ValueError(f"Invalid asset {name}")
    return data


def fingerprint(key):
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-in", str(key), "-outform", "DER"], timeout=10)
    return hashlib.sha256(der).hexdigest()


def verify(raw, signature, key, *, minimum=0, previous_digest=None, expected_key=KEY_FINGERPRINT):
    data = parse(raw)
    key_bytes = key.read_bytes()
    if len(signature) != 64:
        raise ValueError("Unexpected Belt signing key or signature")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        with tempfile.TemporaryDirectory() as temp:
            message, signed, public_file = (Path(temp) / name for name in ("message", "signature", "public.pem"))
            public_file.write_bytes(key_bytes)
            if fingerprint(public_file) != expected_key:
                raise ValueError("Unexpected Belt signing key or signature")
            message.write_bytes(raw)
            signed.write_bytes(signature)
            args = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public_file),
                    "-rawin", "-in", str(message), "-sigfile", str(signed)]
            if subprocess.run(args, capture_output=True, timeout=10).returncode:
                raise ValueError("Invalid Belt catalogue signature")
    else:
        public = load_pem_public_key(key_bytes)
        if not isinstance(public, Ed25519PublicKey):
            raise ValueError("Unexpected Belt public key type")
        if hashlib.sha256(public.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest() != expected_key:
            raise ValueError("Unexpected Belt signing key or signature")
        try:
            public.verify(signature, raw)
        except InvalidSignature:
            raise ValueError("Invalid Belt catalogue signature") from None
    digest = hashlib.sha256(raw).hexdigest()
    if data["sequence"] < minimum or (data["sequence"] == minimum and previous_digest not in (None, digest)):
        raise ValueError("Belt release sequence was rolled back or reused")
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
        raise ValueError(f"Belt asset differs from the signed catalogue: {path.name}")


def release_url(sequence, filename):
    if type(sequence) is not int or not 1 <= sequence <= 999999999 or filename not in (
            *ASSETS, "belt-release.json", "belt-release.json.sig"):
        raise ValueError("Invalid Belt release asset")
    return f"https://github.com/{FORK}/releases/download/belt-{sequence}/{filename}"
