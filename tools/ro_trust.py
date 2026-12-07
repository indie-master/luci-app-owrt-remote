#!/usr/bin/env python3
"""Initialize an independent installation trust store or authorize a forward key rotation."""
import argparse
import base64
import fcntl
import json
import os
from pathlib import Path
import stat
import secrets
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docker/hub"))
from belt_release import fingerprint


def key(path, private=False):
    if private:
        path = path.absolute()
        st = path.lstat()
        if (
            path.resolve() != path
            or ROOT in path.parents
            or not stat.S_ISREG(st.st_mode)
            or st.st_uid != os.geteuid()
            or st.st_nlink != 1
            or st.st_mode & 0o077
        ):
            raise ValueError("Protect the offline signing key first")
        obj = serialization.load_pem_private_key(path.read_bytes(), password=None)
    else:
        obj = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(obj, Ed25519PrivateKey if private else Ed25519PublicKey):
        raise ValueError("Expected Ed25519")
    return obj


def publish(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        name = Path(f.name)
        try:
            f.write(raw)
            os.fchmod(f.fileno(), 0o644)
            f.flush()
            os.fsync(f.fileno())
        except BaseException:
            name.unlink()
            raise
    try:
        os.replace(name, path)
        fd = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        name.unlink(missing_ok=True)


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def operate(args):
    directory = args.store.absolute()
    if directory.resolve() != directory or ROOT == directory or ROOT in directory.parents:
        raise ValueError("Choose a trust store outside the checkout")
    if args.action == "init":
        pin = fingerprint(args.public)
        key(args.public)
        if args.pin_file.read_text().strip() != pin:
            raise ValueError("Public key differs from the independent expected fingerprint")
        directory.mkdir(mode=0o755)
        # The non-root HUB must traverse this public-only store even under umask 077.
        directory.chmod(0o755)
        publish(directory / (pin + ".pem"), args.public.read_bytes())
        publish(
            directory / "epochs.json",
            canonical({"installation": secrets.token_hex(16), "epochs": [{"since": 1, "pin": pin}]}),
        )
        return
    if directory.stat().st_uid != os.geteuid() or directory.stat().st_mode & 0o022:
        raise ValueError("Untrusted policy directory")
    with (directory / ".rotation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        policy = json.loads((directory / "epochs.json").read_bytes())
        old = policy["epochs"][-1]
        new = fingerprint(args.public)
        new_key = key(args.public)
        raw = canonical(
            {"installation": policy["installation"], "old": old["pin"], "new": new, "since": args.since}
        )
        if not old["since"] < args.since <= 999999999 or new in {row["pin"] for row in policy["epochs"]}:
            raise ValueError("Rotation must advance the sequence and use a new key")
        if args.action == "authorize":
            proofs = [key(path, True).sign(raw) for path in (args.old_key, args.new_key)]
        else:
            package = json.loads(args.proof.read_text())
            if package["transition"] != json.loads(raw):
                raise ValueError("Transition differs from this installation and sequence")
            proofs = [
                base64.b64decode(package[k], validate=True) for k in ("old_signature", "new_signature")
            ]
        key(directory / (old["pin"] + ".pem")).verify(proofs[0], raw)
        new_key.verify(proofs[1], raw)
        if args.action == "authorize":
            with args.proof.open("xb") as out:
                out.write(
                    canonical(
                        {
                            "transition": json.loads(raw),
                            "old_signature": base64.b64encode(proofs[0]).decode(),
                            "new_signature": base64.b64encode(proofs[1]).decode(),
                        }
                    )
                )
        else:
            # Write immutable public material before atomically publishing the epoch.
            publish(directory / (new + ".pem"), args.public.read_bytes())
            policy["epochs"].append({"since": args.since, "pin": new})
            publish(directory / "epochs.json", canonical(policy))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--store", type=Path, required=True)
    ops = cli.add_subparsers(dest="action", required=True)
    init = ops.add_parser("init")
    init.add_argument("--pin-file", type=Path, required=True)
    sign = ops.add_parser("authorize")
    sign.add_argument("--old-key", type=Path, required=True)
    sign.add_argument("--new-key", type=Path, required=True)
    activate = ops.add_parser("activate")
    for op in (sign, activate):
        op.add_argument("--since", type=int, required=True)
        op.add_argument("--proof", type=Path, required=True)
    for op in (init, sign, activate):
        op.add_argument("--public", type=Path, required=True)
    operate(cli.parse_args())
