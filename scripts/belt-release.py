#!/usr/bin/env python3
"""Stage a tested bundle and sign its immutable release catalogue offline."""
import argparse
import gzip
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docker/hub"))
from belt_release import ASSETS, COMPATIBILITY, FORK, KEY_FINGERPRINT, file_info, fingerprint, parse, verify

spec = importlib.util.spec_from_file_location("builder", ROOT / "scripts/prepare-belt-v126-agent.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
JOBS = {"operator-python310", "rehearsal", "hub-arm64"} | {
    f"host-{version}-{arch}" for version in ("20.04", "22.04", "24.04", "26.04") for arch in ("amd64", "arm64")
}


def archive(source, destination):
    with destination.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            for path in sorted(source.rglob("*")):
                if not path.is_file() or path.is_symlink():
                    if path.is_dir() and not path.is_symlink():
                        continue
                    raise ValueError(f"Unexpected bundle entry: {path}")
                entry = tar.gettarinfo(str(path), arcname=path.relative_to(source).as_posix())
                entry.uid = entry.gid = entry.mtime = 0
                entry.uname = entry.gname = ""
                entry.mode = 0o644
                with path.open("rb") as payload:
                    tar.addfile(entry, payload)


def inventory(root):
    return {path.relative_to(root).as_posix(): file_info(path)
            for path in sorted(root.rglob("*")) if not path.is_dir() or path.is_symlink()}


def image_identity(image, revision):
    data, = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))
    labels = data["Config"]["Labels"]
    source_hash = file_info(ROOT / "vps/owrt-remote-hub.py")["sha256"]
    if (labels.get("org.opencontainers.image.revision") != revision
            or labels.get("org.router-orchestrator.hub-source-sha256") != source_hash
            or (data["Os"], data["Architecture"]) != ("linux", "amd64")):
        raise ValueError("Docker image does not identify this checkout")
    return data["Id"]


def stage(destination, image):
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT):
        raise ValueError("Build from a clean Git checkout")
    data = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
    if (data["upstream_version"], data["upstream_release"]) != (126, 10):
        raise ValueError("This agent adaptation is reviewed only for upstream v126-r10")
    identity = image_identity(image, revision)
    destination.mkdir(mode=0o700)
    builder.prepare_bundle(destination / "agent", data["sequence"], revision)
    with subprocess.Popen(["docker", "image", "save", identity], stdout=subprocess.PIPE) as saved:
        with (destination / "belt-hub.tar.gz").open("wb") as file, gzip.GzipFile(fileobj=file, filename="", mode="wb", mtime=0) as zipped:
            shutil.copyfileobj(saved.stdout, zipped)
        if saved.wait():
            raise ValueError("Docker save failed")
    data.update(revision=revision, docker_image_id=identity, schema=1, compatibility=COMPATIBILITY)
    data["agent_inventory"] = inventory(destination / "agent")
    data["hub"] = file_info(destination / "belt-hub.tar.gz")
    (destination / "candidate.json").write_text(json.dumps(data, sort_keys=True) + "\n")


def reviewed_run(run, revision):
    if not re.fullmatch(r"[0-9]{1,20}", run) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Require exact workflow run ID and Git SHA")
    def github(endpoint):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{FORK}/actions/{endpoint}"]))
    info = github(f"runs/{run}")
    jobs = github(f"runs/{run}/jobs?filter=latest&per_page=100")
    if (info["head_sha"] != revision or info["head_repository"]["full_name"] != FORK
            or info["head_branch"] != "feature/upstream-v126-r10-docker"
            or info["path"] != ".github/workflows/belt-docker-hub.yml" or info["conclusion"] != "success"
            or {job["name"] for job in jobs["jobs"] if job["conclusion"] == "success"} != JOBS
            or jobs["total_count"] != len(JOBS)):
        raise ValueError("CI did not verify this revision and every required job")


def sign_candidate(run, revision, key, destination):
    reviewed_run(run, revision)
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != revision or (
            subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)):
        raise ValueError("Signing requires the exact clean reviewed checkout")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        root = Path(temp)
        artifact = root / "candidate"
        subprocess.run(["gh", "run", "download", run, "--repo", FORK,
                        "--name", f"belt-candidate-{revision}", "--dir", str(artifact)], check=True)
        data = json.loads((artifact / "candidate.json").read_text())
        declared = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
        if data.get("revision") != revision or any(data.get(k) != v for k, v in declared.items()):
            raise ValueError("Candidate release identity differs from checkout")
        expected = root / "expected"
        builder.prepare_bundle(expected, declared["sequence"], revision)
        agent_info = inventory(artifact / "agent")
        if agent_info != data.pop("agent_inventory") or agent_info != inventory(expected):
            raise ValueError("Candidate agent files differ from independently rebuilt inventory")
        hub = artifact / "belt-hub.tar.gz"
        if data.pop("hub") != file_info(hub):
            raise ValueError("Candidate HUB archive differs from CI inventory")
        public = root / "public.pem"
        subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)], check=True)
        if fingerprint(public) != KEY_FINGERPRINT:
            raise ValueError("Signing key differs from the enrolled Belt key")
        output = root / "release"
        output.mkdir()
        for name in ("local.manifest", "router-update.manifest"):
            builder.sign(key, artifact / "agent" / name)
            subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", public, "-rawin",
                            "-in", artifact / "agent" / name,
                            "-sigfile", artifact / "agent" / (name + ".sig")], check=True)
        archive(artifact / "agent", output / "belt-agent.tar.gz")
        hub.rename(output / hub.name)
        shutil.copyfile(ROOT / "deploy/belt/host-requirements.json", output / "host-requirements.json")
        data["assets"] = {name: file_info(output / name) for name in ASSETS}
        catalog = output / "belt-release.json"
        raw = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
        parse(raw)
        catalog.write_bytes(raw)
        builder.sign(key, catalog)
        verify(raw, (output / "belt-release.json.sig").read_bytes(), public)
        if destination.exists():
            raise FileExistsError(destination)
        output.rename(destination)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    pack = commands.add_parser("stage")
    pack.add_argument("--image", required=True)
    sign = commands.add_parser("sign")
    sign.add_argument("--run", required=True)
    sign.add_argument("--revision", required=True)
    sign.add_argument("--key", type=Path, required=True)
    for command in (pack, sign):
        command.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    if args.action == "stage":
        stage(args.output.absolute(), args.image)
    else:
        sign_candidate(args.run, args.revision, args.key.absolute(), args.output.absolute())
