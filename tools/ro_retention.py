#!/usr/bin/env python3
"""Review and expire inactive Router Orchestrator checkpoints and local release copies."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import shutil
import subprocess
import tarfile
import time

CHECKPOINT = re.compile(r"v126-checkpoint\.[a-zA-Z0-9_-]+\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}\Z")
ARCHIVES = {"previous-image.tar", "rollback-image.tar", "bridge-image.tar", "state.tar"}


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True)


def container_references():
    ids = docker("container", "ls", "-aq", "--no-trunc").split()
    containers = json.loads(docker("container", "inspect", *ids)) if ids else []
    mounts = {
        Path(m["Source"]).resolve()
        for container in containers
        for m in container["Mounts"]
        if m["Type"] == "bind"
    }
    return {container["Image"] for container in containers}, mounts


def mounted(path, mounts):
    return any(path == m or path in m.parents or m in path.parents for m in mounts)


def managed(path, *, directory=False):
    st = path.lstat()
    return (
        (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode)
        and st.st_uid == os.geteuid()
        and not st.st_mode & 0o022
        and (directory or st.st_nlink == 1)
    )


def checksum(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024**2), b""):
            h.update(chunk)
    return h.hexdigest()


def expired_stages(root, cutoff):
    """Only marked, private image staging directories from the HUB upgrader are eligible."""
    directories = []
    files = []
    for directory in root.glob("ro-verify-*"):
        if (
            not re.fullmatch(r"ro-verify-[a-zA-Z0-9_-]+", directory.name)
            or not managed(directory, directory=True)
            or directory.stat().st_mode & 0o077
        ):
            continue
        marker = directory / ".ro-stage.json"
        if not marker.is_file() or not managed(marker) or marker.stat().st_size > 1024:
            continue
        entries = list(directory.iterdir())
        if any(f.name not in {marker.name, "belt-hub.tar.gz"} or not managed(f) for f in entries):
            continue
        if max(f.stat().st_mtime for f in (directory, *entries)) >= cutoff:
            continue
        record = json.loads(marker.read_bytes())
        asset = record.get("asset", {})
        if (
            record.get("directory") != directory.name
            or record.get("purpose") != "verify-hub-image"
            or type(asset.get("size")) is not int
            or not 1 <= asset["size"] <= 512 * 1024**2
            or not DIGEST.fullmatch(asset.get("sha256", ""))
        ):
            continue
        archive = directory / "belt-hub.tar.gz"
        if archive.exists():
            size = archive.stat().st_size
            digest = checksum(archive)
            if size > asset["size"] or (size == asset["size"] and digest != asset["sha256"]):
                continue
            files.append((str(archive.relative_to(root)), size, digest))
        directories.append((directory.name, checksum(marker)))
    return files, sorted(directories)


def archived_image_id(path):
    """Identify a Docker save without loading it or trusting its tags."""
    try:
        with tarfile.open(path, "r:") as archive:
            def read(name):
                matches = [item for item in archive.getmembers() if item.name == name]
                if len(matches) != 1 or not matches[0].isfile() or not 1 <= matches[0].size <= 1024**2:
                    raise ValueError("Invalid image archive member")
                with archive.extractfile(matches[0]) as stream:
                    return stream.read()
            item, = json.loads(read("manifest.json"))
            name = item["Config"]
            if re.fullmatch(r"(?:blobs/sha256/[a-f0-9]{64}|[a-f0-9]{64}[.]json)", name):
                digest = hashlib.sha256(read(name)).hexdigest()
                if digest in name:
                    return "sha256:" + digest
    except (OSError, KeyError, TypeError, ValueError, tarfile.TarError):
        pass
    return None


def plan(root, keep, days):
    if keep < 1 or days < 1 or root != root.resolve() or not managed(root, directory=True):
        raise ValueError("Invalid installation root or retention limits")
    cutoff = time.time() - days * 86400
    active, mounts = container_references()
    saved = []
    for p in root.iterdir():
        if not CHECKPOINT.fullmatch(p.name):
            continue
        if not managed(p, directory=True) or not all(managed(p / n) for n in ("upgrade.json", "phase")):
            raise ValueError("Unrecognised checkpoint")
        record = json.loads((p / "upgrade.json").read_text())
        images = {record[k] for k in ("previous", "candidate", "rollback")}
        if not all(IMAGE.fullmatch(i) for i in images):
            raise ValueError("Invalid checkpoint image inventory")
        phase = (p / "phase").read_text().strip()
        if phase not in {"committed", "rolled-back", "rolled-back-previous"}:
            raise ValueError("Unfinished operation protects all rollback resources")
        saved.append(((p / "upgrade.json").stat().st_mtime, p, images, record))
    files, directories = expired_stages(root, cutoff)
    directories = [entry for entry in directories if not mounted(root / entry[0], mounts)]
    protected = set(active)
    archived = set()
    saved.sort(reverse=True)
    for i, (mtime, p, images, record) in enumerate(saved):
        if i < keep or mtime >= cutoff or active & images:
            protected.update(images)
            continue
        index = p / "archives.json"
        if not managed(index):
            raise ValueError("Invalid checkpoint archive index")
        for name, digest in json.loads(index.read_text()).items():
            if name not in ARCHIVES or not DIGEST.fullmatch(digest):
                raise ValueError("Unexpected checkpoint file")
            file = p / name
            if not file.exists() and not file.is_symlink():
                continue
            if not managed(file) or checksum(file) != digest:
                raise ValueError("Checkpoint archive identity changed")
            files.append((str(file.relative_to(root)), file.stat().st_size, digest))
            expected = {"previous-image.tar": "previous", "bridge-image.tar": "rollback",
                        "rollback-image.tar": "rollback"}.get(name)
            if expected:
                image_id = archived_image_id(file)
                if image_id and image_id == record[expected]:
                    archived.add(image_id)
    # Local, content-addressed downloads and interrupted imports produced by
    # retain_download. Never visit application state or arbitrary temp paths.
    cache = root / "release-downloads"
    if cache.exists() or cache.is_symlink():
        if not managed(cache, directory=True):
            raise ValueError("Unsafe release download directory")
        downloads = []
        for file in cache.iterdir():
            if not re.fullmatch(r"[a-f0-9]{64}\.(?:zip|partial)", file.name) or not managed(file):
                raise ValueError("Unexpected local download")
            downloads.append((file.stat().st_mtime, file))
        for i, (mtime, file) in enumerate(sorted(downloads, reverse=True)):
            if i >= keep and mtime < cutoff:
                digest = checksum(file)
                if file.suffix == ".zip" and digest != file.stem:
                    raise ValueError("Download digest changed")
                files.append((str(file.relative_to(root)), file.stat().st_size, digest))
    # Labels and byte-verified checkpoint archives establish project ownership.
    # Docker also enforces container references at deletion time.
    known = set().union(*(row[2] for row in saved))
    eligible = set(
        docker(
            "image",
            "ls",
            "--no-trunc",
            "--quiet",
            "--filter",
            "label=org.opencontainers.image.title=Router Orchestrator HUB",
        ).split()
    )
    if archived - protected:
        loaded = set(docker("image", "ls", "--no-trunc", "--quiet").split())
        eligible.update(archived & loaded)
    images = []
    for image_id in sorted((eligible & known) - protected):
        (item,) = json.loads(docker("image", "inspect", image_id))
        images.append((image_id, item["Size"]))
    files = [entry for entry in files if not mounted((root / entry[0]).parent, mounts)]
    return {
        "files": sorted(files),
        "staging_directories": directories,
        "images": images,
        "file_bytes": sum(f[1] for f in files),
        "image_bytes_before_shared_layers": sum(i[1] for i in images),
    }


def retain_download(root, original):
    """Keep only an original ZIP that the caller already verified against CI."""
    if root != root.resolve() or not managed(root, directory=True):
        raise ValueError("Invalid cache root")
    cache = root / "release-downloads"
    cache.mkdir(mode=0o700, exist_ok=True)
    if not managed(cache, directory=True):
        raise ValueError("Unsafe release cache")
    digest = checksum(original)
    target = cache / (digest + ".zip")
    # Serialize writers using this stable directory inode, including interrupted retries.
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if target.exists() or target.is_symlink():
            if not managed(target) or checksum(target) != digest:
                raise ValueError("Cached ZIP identity changed")
            return
        pending = cache / (digest + ".partial")
        if pending.exists() or pending.is_symlink():
            if not managed(pending):
                raise ValueError("Unexpected unfinished download")
            pending.unlink()
        with pending.open("xb") as stream, original.open("rb") as source:
            shutil.copyfileobj(source, stream)
            stream.flush()
            os.fsync(stream.fileno())
        if checksum(pending) != digest:
            raise ValueError("ZIP changed during archival")
        os.replace(pending, target)
        cache_fd = os.open(cache, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(cache_fd)
        finally:
            os.close(cache_fd)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--keep", type=int, default=3)
    parser.add_argument("--days", type=int, default=30)
    parser.add_argument("--confirm-plan", help="SHA256 of a reviewed dry run")
    args = parser.parse_args()
    # Serialize with the existing HUB upgrade and token migration protocol.
    fd = os.open("/run/lock/belt-agent-token-migration.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        root = args.root.absolute()
        # Match the importer lock even if this is the first download for this installation.
        if root.resolve() != root or not managed(root, directory=True):
            raise ValueError("Invalid installation root")
        root_fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(root_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            apply_policy(args, root)
        finally:
            os.close(root_fd)


def apply_policy(args, root):
    report = plan(root, args.keep, args.days)
    digest = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
    if not args.confirm_plan:
        print(json.dumps({**report, "confirm_plan": digest}, indent=2))
        return
    if digest != args.confirm_plan:
        raise ValueError("Plan changed; review a new dry run")
    for name, size, expected in report["files"]:
        p = root / name
        if mounted(p, container_references()[1]) or not managed(p) or checksum(p) != expected:
            raise ValueError("File changed after planning")
        p.unlink()
    for name, marker_hash in report["staging_directories"]:
        directory = root / name
        marker = directory / ".ro-stage.json"
        if (
            mounted(directory, container_references()[1])
            or not managed(directory, directory=True)
            or set(directory.iterdir()) != {marker}
            or not managed(marker)
            or checksum(marker) != marker_hash
        ):
            raise ValueError("Staging directory changed after planning")
        marker.unlink()
        directory.rmdir()
    for image_id, _ in report["images"]:
        if image_id in container_references()[0]:
            raise ValueError("Image acquired a container reference")
        docker("image", "rm", image_id)


if __name__ == "__main__":
    main()
