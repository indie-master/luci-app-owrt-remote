#!/usr/bin/env python3
"""Download and verify one exact published Belt release from the fork."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker/hub"))
from belt_release import ASSETS, FORK, release_url, verify, verify_asset


def fetch(sequence, key, output, previous=None):
    if output.exists():
        raise FileExistsError(output)
    names = ("belt-release.json", "belt-release.json.sig", *ASSETS)
    release_url(sequence, names[0])  # Validate the immutable tag name.
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        stage = Path(temp) / "verified"
        stage.mkdir(mode=0o700)
        def download(names):
            patterns = [value for name in names for value in ("--pattern", name)]
            subprocess.run(["gh", "release", "download", f"belt-{sequence}", "--repo", FORK,
                            "--dir", stage, *patterns], check=True, timeout=300)
        minimum, old_digest = 0, None
        if previous:
            prior_raw = (previous / names[0]).read_bytes()
            prior = verify(prior_raw, (previous / names[1]).read_bytes(), key)
            minimum, old_digest = prior["sequence"], hashlib.sha256(prior_raw).hexdigest()
        download(names[:2])
        data = verify((stage / names[0]).read_bytes(), (stage / names[1]).read_bytes(), key,
                      minimum=minimum, previous_digest=old_digest)
        if data["sequence"] != sequence:
            raise ValueError("Signed release differs from requested GitHub tag")
        download(tuple(ASSETS))
        for name in ASSETS:
            verify_asset(data, stage / name)
        stage.rename(output)
        print(json.dumps({"revision": data["revision"], "sequence": sequence, "directory": str(output)}))


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--sequence", required=True, type=int)
    cli.add_argument("--public-key", required=True, type=Path)
    cli.add_argument("--output", required=True, type=Path)
    cli.add_argument("--previous", type=Path)
    args = cli.parse_args()
    fetch(args.sequence, args.public_key, args.output, args.previous)
