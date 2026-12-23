#!/usr/bin/env python3
"""Download and verify one exact published Router Orchestrator release from the fork."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "docker/hub"))
from belt_release import ASSETS, FORK, release_tag, release_url, verify, verify_asset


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
            subprocess.run(["gh", "release", "download", release_tag(sequence), "--repo", FORK,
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


def publish_pointer(state, sequence):
    """Use directory-relative operations, also when ancestors deny the HUB user traversal."""
    fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    name = ".belt-release-" + secrets.token_hex(16)
    created = False
    try:
        pending = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        created = True
        with os.fdopen(pending, "w") as stream:
            stream.write(str(sequence) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, "belt-release-current", src_dir_fd=fd, dst_dir_fd=fd)
        created = False
        os.fsync(fd)
    finally:
        if created:
            os.unlink(name, dir_fd=fd)
        os.close(fd)


def discover(state, key, local=None):
    """Run on the HUB host with read-only GitHub credentials and state ownership."""
    cache = state / "belt-release-cache"
    cache.mkdir(mode=0o700, exist_ok=True)
    if cache.is_symlink() or cache.stat().st_uid != os.getuid() or cache.stat().st_mode & 0o022:
        raise ValueError("Release cache must belong to the catalogue refresh user")
    pointer = state / "belt-release-current"
    if pointer.is_symlink():
        raise ValueError("Invalid active catalogue pointer")
    with os.fdopen(os.open(cache / ".refresh.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if local:
            source_raw = (local/"belt-release.json").read_bytes()
            source = verify(source_raw,
                            (local/"belt-release.json.sig").read_bytes(),key)
            sequence = source["sequence"]
        else:
            releases = json.loads(subprocess.check_output(
                ["gh", "release", "list", "--repo", FORK, "--limit", "100", "--json", "tagName,isDraft,isPrerelease"], timeout=45))
            sequences = []
            for item in releases:
                tag = item["tagName"]
                match = re.fullmatch(r"(?:belt|router-orchestrator)-([1-9][0-9]{0,8})", tag)
                if match and not (item["isDraft"] or item["isPrerelease"]):
                    number = int(match[1])
                    if tag == release_tag(number):
                        sequences.append(number)
            if not sequences:
                print("No published stable Router Orchestrator catalogue")
                return
            sequence = max(sequences)
        previous = state / "belt-release"
        if pointer.exists():
            active = pointer.read_text().strip()
            if not re.fullmatch(r"[1-9][0-9]{0,8}", active):
                raise ValueError("Invalid active catalogue pointer")
            previous = cache / f"belt-{active}"
            if not (previous / "belt-release.json").is_file():
                raise ValueError("Active catalogue is missing; restore verified state first")
        old_raw = previous / "belt-release.json"
        minimum, old_digest = 0, None
        if old_raw.is_file():
            raw = old_raw.read_bytes()
            minimum = verify(raw, (previous / "belt-release.json.sig").read_bytes(), key)["sequence"]
            old_digest = hashlib.sha256(raw).hexdigest()
            if pointer.exists() and minimum != int(active):
                raise ValueError("Active catalogue sequence differs from pointer")
        if sequence < minimum:
            raise ValueError("GitHub catalogue predates the current verified release")
        target = cache / f"belt-{sequence}"
        marker = state / "belt-hub-release.json"
        record = None
        if marker.exists():
            record = json.loads(marker.read_text())
            if (sequence < record["sequence"] or (local and sequence == record["sequence"]
                    and hashlib.sha256(source_raw).hexdigest() != record["sha256"])):
                raise ValueError("Catalogue conflicts with installed high-water mark")
        if local and target.exists() and (local/"belt-release.json").read_bytes() != (target/"belt-release.json").read_bytes():
            raise ValueError("Sequence already used for a different catalogue")
        if not target.exists():
            if local:
                with tempfile.TemporaryDirectory(dir=cache) as temp:
                    staged = Path(temp)/"release"
                    staged.mkdir(mode=0o700)
                    for name in ("belt-release.json","belt-release.json.sig",*ASSETS):
                        if (local/name).is_symlink() or not (local/name).is_file():
                            raise ValueError("Invalid local signed release file")
                        shutil.copyfile(local/name,staged/name)
                    scoped=verify((staged/"belt-release.json").read_bytes(),(staged/"belt-release.json.sig").read_bytes(),
                                  key,minimum=minimum,previous_digest=old_digest)
                    if (staged/"belt-release.json").read_bytes() != source_raw:
                        raise ValueError("Local catalogue changed during staging")
                    for name in ASSETS:
                        verify_asset(scoped,staged/name)
                    staged.rename(target)
            else:
                fetch(sequence, key, target, previous if minimum else None)
        target_raw = (target / "belt-release.json").read_bytes()
        if record and sequence == record["sequence"] and hashlib.sha256(target_raw).hexdigest() != record["sha256"]:
            raise ValueError("Cached catalogue differs from installed high-water mark")
        data = verify(target_raw, (target / "belt-release.json.sig").read_bytes(),
                      key, minimum=minimum, previous_digest=old_digest)
        if data["sequence"] != sequence:
            raise ValueError("GitHub tag and cached catalogue differ")
        for name in ASSETS:
            verify_asset(data, target / name)
        if not pointer.exists() or pointer.read_text().strip() != str(sequence):
            publish_pointer(state, sequence)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sequence", type=int)
    mode.add_argument("--discover", type=Path, metavar="HUB_STATE")
    cli.add_argument("--local",type=Path,help="Activate a locally delivered signed set with --discover")
    cli.add_argument("--public-key", required=True, type=Path)
    cli.add_argument("--output", type=Path)
    cli.add_argument("--previous", type=Path)
    args = cli.parse_args()
    if args.discover:
        if args.output or args.previous:
            cli.error("--discover manages its own output and previous catalogue")
        discover(args.discover, args.public_key, args.local)
    elif args.local or not args.output:
        cli.error("--sequence requires --output")
    else:
        fetch(args.sequence, args.public_key, args.output, args.previous)
