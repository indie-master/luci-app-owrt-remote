"""Receive a signed local release as the unprivileged HUB user."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile

from belt_release import ASSETS, verify, verify_asset
from belt_fleet_update import offer
from fetch_belt_release import discover

LIMITS = {**ASSETS, "belt-release.json": 16384, "belt-release.json.sig": 64}


def activate(state, stream, sequence, digest):
    marker = json.loads((state / "belt-hub-release.json").read_bytes())
    if marker != {"sequence": sequence, "sha256": digest}:
        raise ValueError("HUB high-water mark differs from the proposed catalogue")
    if state.is_symlink() or state.stat().st_uid != os.getuid():
        raise ValueError("Catalogue activation must run as the owner of HUB state")
    cache = state / "belt-release-cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    if cache.is_symlink() or cache.stat().st_uid != os.getuid() or cache.stat().st_mode & 0o022:
        raise ValueError("Unsafe release cache")
    key = state / "belt-agent-public-key.pem"
    with tempfile.TemporaryDirectory(prefix=".ro-activation-", dir=cache) as work:
        stage = Path(work)
        seen = set()
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                if (member.name not in LIMITS or member.name in seen
                        or not member.isfile() or not 0 < member.size <= LIMITS[member.name]):
                    raise ValueError("Invalid signed release delivery inventory")
                with archive.extractfile(member) as source, (stage / member.name).open("xb") as target:
                    shutil.copyfileobj(source, target)
                seen.add(member.name)
        if seen != LIMITS.keys():
            raise ValueError("Incomplete signed release delivery")
        raw = (stage / "belt-release.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Delivered catalogue differs from the installed HUB")
        data = verify(raw, (stage / "belt-release.json.sig").read_bytes(),
                      key, minimum=sequence, previous_digest=digest)
        if data["sequence"] != sequence:
            raise ValueError("Unexpected signed catalogue sequence")
        for name in ASSETS:
            verify_asset(data, stage / name)
        discover(state, key, stage)
    installed, package = offer(state, with_agent=True)
    if installed != data or hashlib.sha256(package).hexdigest() != data["assets"]["belt-agent.tar.gz"]["sha256"]:
        raise ValueError("The active catalogue or agent does not match the delivered release")
    return {"sequence": sequence, "sha256": digest, "status": "verified"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sequence", required=True, type=int)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    print(json.dumps(activate(Path("/var/lib/owrt-remote"), sys.stdin.buffer,
                             args.sequence, args.digest)))


if __name__ == "__main__":
    main()
