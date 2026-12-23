#!/usr/bin/env python3
"""Stage a tested bundle and sign its immutable release catalogue offline."""
import argparse
import gzip
import hashlib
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
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "docker/hub"))
sys.path.insert(0, str(ROOT / "tools"))
from belt_release import ASSETS, COMPATIBILITY, FORK, REPOSITORIES, REPOSITORY_ID, trust_pin, file_info, fingerprint, parse, verify

spec = importlib.util.spec_from_file_location("builder", ROOT / "scripts/prepare-belt-v126-agent.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
JOBS = {"privacy-and-secret-scan", "operator-python310", "rehearsal", "hub-arm64", "openwrt-cold-boot", "installer-safari"} | {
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


def check_image_metadata(platform, config, revision):
    labels = config.get("Labels") or {}
    source_hash = file_info(ROOT / "vps/owrt-remote-hub.py")["sha256"]
    if (labels.get("org.opencontainers.image.revision") != revision
            or labels.get("org.router-orchestrator.hub-source-sha256") != source_hash
            or config.get("User") != "23088:23088"
            or platform != ("linux", "amd64")):
        raise ValueError("Docker image does not identify this checkout")


def image_identity(image, revision):
    data, = json.loads(subprocess.check_output(["docker", "image", "inspect", image]))
    check_image_metadata((data["Os"], data["Architecture"]), data["Config"], revision)
    return data["Id"]


def verify_image_archive(path, revision, expected_id):
    with tarfile.open(path, "r:gz") as saved:
        def metadata(name):
            member, = [item for item in saved.getmembers() if item.name == name]
            if not member.isfile() or not 1 <= member.size <= 1024**2:
                raise ValueError(f"Invalid Docker archive metadata: {name}")
            with saved.extractfile(member) as stream:
                return stream.read()

        item, = json.loads(metadata("manifest.json"))
        name = item["Config"]
        if not re.fullmatch(r"(?:blobs/sha256/[a-f0-9]{64}|[a-f0-9]{64}\.json)", name):
            raise ValueError("Unexpected Docker configuration filename")
        raw = metadata(name)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_id != "sha256:" + digest or digest not in name:
            raise ValueError("Docker archive config digest differs from the declared image ID")
        data = json.loads(raw)
        check_image_metadata((data["os"], data["architecture"]), data["config"], revision)


def stage(destination, image):
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT):
        raise ValueError("Build from a clean Git checkout")
    data = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
    upstream = json.loads((ROOT / "deploy/belt/upstream-lock.json").read_text())
    if (data["upstream_tag"], data["upstream_commit"]) != (upstream["tag"], upstream["commit"]):
        raise ValueError("Candidate upstream identity differs from the verified source lock")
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


def github(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{FORK}/actions/{endpoint}"], timeout=30))


def reviewed_run(run, revision):
    if not re.fullmatch(r"[0-9]{1,20}", run) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Require exact workflow run ID and Git SHA")
    info = github(f"runs/{run}")
    jobs = github(f"runs/{run}/jobs?filter=latest&per_page=100")
    if (info["head_sha"] != revision or info["head_repository"]["full_name"] not in REPOSITORIES
            or info["head_repository"]["id"] != REPOSITORY_ID
            or info["head_branch"] != "feature/upstream-v126-r10-docker"
            or info["path"] != ".github/workflows/belt-docker-hub.yml" or info["conclusion"] != "success"
            or {job["name"] for job in jobs["jobs"] if job["conclusion"] == "success"} != JOBS
            or jobs["total_count"] != len(JOBS)):
        raise ValueError("CI did not verify this revision and every required job")


def download_candidate(run, revision, root, allowed, local_zip=None, artifact_id=None):
    for attempt in range(5):
        listing = github(f"runs/{run}/artifacts?per_page=100")
        matches = [item for item in listing["artifacts"] if item["name"] == f"router-orchestrator-candidate-{revision}"]
        if matches:
            entry, = matches
            break
        if attempt < 4:
            time.sleep(2**attempt)
    else:
        raise ValueError("The reviewed run did not list its exact candidate archive")
    limit = ASSETS["belt-hub.tar.gz"] + 40 * 1024**2
    expected_size = entry["size_in_bytes"]
    if (entry["expired"] or type(entry["id"]) is not int or entry["id"] < 1
            or type(expected_size) is not int or not 1 <= expected_size <= limit
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", entry.get("digest") or "")):
        raise ValueError("GitHub Actions artifact does not have a usable size and digest")
    if artifact_id is not None and artifact_id != entry["id"]:
        raise ValueError("Artifact ID differs from the selected GitHub Actions run")
    zipped = root / "candidate.zip"
    with zipped.open("xb") as target:
        if local_zip is None:
            route = f"repos/{FORK}/actions/artifacts/{entry['id']}/zip"
            for attempt in range(5):
                if attempt:
                    time.sleep(2**attempt)
                    target.seek(0)
                    target.truncate()
                # A cached redirect can expire before the Actions blob becomes available.
                resource = route if not attempt else f"{route}?attempt={time.time_ns()}"
                result = subprocess.run(["gh", "api", resource], stdout=target, stderr=subprocess.PIPE,
                                        timeout=300)
                if result.returncode == 0:
                    break
            else:
                status = re.search(rb"HTTP ([1-5][0-9]{2})", result.stderr)
                reason = "HTTP " + status[1].decode() if status else "download failed"
                raise ValueError(f"GitHub Actions artifact storage did not return the archive ({reason})")
        else:
            if artifact_id is None or not local_zip.is_file() or local_zip.is_symlink():
                raise ValueError("Provide the original CI ZIP as a regular file and its artifact ID")
            with local_zip.open("rb") as source:
                remaining = expected_size
                while remaining:
                    chunk = source.read(min(remaining, 1024**2))
                    if not chunk:
                        raise ValueError("CI ZIP ended before the API-declared size")
                    target.write(chunk)
                    remaining -= len(chunk)
                if source.read(1):
                    raise ValueError("CI ZIP exceeds the API-declared size")
    if file_info(zipped) != {"size": expected_size, "sha256": entry["digest"][7:]}:
        raise ValueError("GitHub Actions artifact size or digest differs")
    artifact = root / "candidate"
    artifact.mkdir()
    extract_candidate(zipped, artifact, allowed)
    return artifact


def extract_candidate(zipped, artifact, allowed):
    with zipfile.ZipFile(zipped) as archive:
        names = set()
        for item in archive.infolist():
            path = item.filename
            if item.is_dir() and path in {parent.as_posix() + "/" for file in allowed for parent in Path(file).parents}:
                continue
            if path not in allowed or path in names or not 1 <= item.file_size <= allowed[path]:
                raise ValueError(f"Unexpected candidate archive member: {path!r}")
            names.add(path)
            target = artifact / path
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(item) as source, target.open("xb") as destination:
                shutil.copyfileobj(source, destination)
        if names != allowed.keys():
            raise ValueError("GitHub Actions artifact inventory is incomplete")


def security_gate(artifact, architecture="amd64"):
    if architecture == "amd64":
        candidate = json.loads((artifact / "candidate.json").read_text())
        image_id = candidate["docker_image_id"]
        revision = candidate["revision"]
    elif architecture == "arm64":
        archived, = json.loads((artifact / "docker-inspect.json").read_text())
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        image_id = archived["Id"]
        if (archived["Architecture"] != architecture or archived["Os"] != "linux"
                or archived["Config"]["Labels"].get("org.opencontainers.image.revision") != revision
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id)):
            raise ValueError("Invalid native Docker image identity")
    else:
        raise ValueError("Unknown release architecture")
    report = json.loads((artifact / "trivy.json").read_text())
    metadata = report["Metadata"]
    image = metadata["ImageConfig"]
    os_targets = [item for item in report["Results"] if item.get("Class") == "os-pkgs"]
    if (metadata.get("ImageID") != image_id
            or image.get("architecture") != architecture
            or image["config"]["Labels"]["org.opencontainers.image.revision"] != revision
            or metadata["OS"]["Family"] != "ubuntu" or not metadata["OS"]["Name"].startswith("24.04")
            or len(os_targets) != 1 or os_targets[0].get("Type") != "ubuntu"
            or not any(item.get("Class") == "lang-pkgs" and item.get("Type") == "python-pkg"
                       and item.get("Packages") for item in report["Results"])):
        raise ValueError("Incomplete Trivy scan or scan identity differs from the reviewed candidate")
    required_packages = {"openssh-client", "libc6", "libc-bin", "login", "passwd"}
    if not required_packages <= {pkg["Name"] for pkg in os_targets[0]["Packages"]}:
        raise ValueError("Trivy did not inventory required security packages")
    runtime = (artifact / "runtime.txt").read_text()
    if re.findall(r"(?m)^image-id (sha256:[a-f0-9]{64})$", runtime) != [image_id]:
        raise ValueError("Runtime inventory differs from the reviewed candidate")
    minimum_packages = {"openssh-client": "1:9.6p1-3ubuntu13.18",
                        "libc6": "2.39-0ubuntu8.13", "libc-bin": "2.39-0ubuntu8.13",
                        "login": "1:4.13+dfsg1-4ubuntu3.4", "passwd": "1:4.13+dfsg1-4ubuntu3.4"}
    for package, minimum in minimum_packages.items():
        name = re.escape(package)
        version, = re.findall(rf"(?m)^{name}[ \t]+([0-9][0-9A-Za-z.+:~\-]*)$", runtime)
        subprocess.run(["dpkg", "--compare-versions", version, "ge", minimum], check=True)
    blocked_cves = {"CVE-2026-60002", "CVE-2026-136270", "CVE-2026-150246"}
    findings = [(item["VulnerabilityID"], item["PkgName"]) for result in report["Results"]
                for item in (result.get("Vulnerabilities") or [])
                if item["Severity"] in {"HIGH", "CRITICAL"} or item["VulnerabilityID"] in blocked_cves]
    if findings:
        raise ValueError(f"Release blocked by high/critical vulnerabilities or tracked security advisories: {findings}")
    sbom = json.loads((artifact / "sbom.cdx.json").read_text())
    if sbom.get("bomFormat") != "CycloneDX" or not sbom.get("components"):
        raise ValueError("Candidate CycloneDX SBOM missing package components")


def verify_candidate(run, revision, root, local_zip=None, artifact_id=None):
    reviewed_run(run, revision)
    return verify_archive_contents(run, revision, root, local_zip, artifact_id)


def verify_archive_contents(run, revision, root, local_zip=None, artifact_id=None):
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != revision or (
            subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)):
        raise ValueError("Verification requires the exact clean reviewed checkout")
    declared = json.loads((ROOT / "deploy/belt/release-input.json").read_text())
    expected = root / "expected"
    builder.prepare_bundle(expected, declared["sequence"], revision)
    expected_files = inventory(expected)
    allowed = {"agent/" + name: info["size"] for name, info in expected_files.items()}
    allowed.update({"candidate.json": 16384, "belt-hub.tar.gz": ASSETS["belt-hub.tar.gz"]})
    allowed.update({"trivy.json": 12 * 1024**2, "sbom.cdx.json": 12 * 1024**2, "runtime.txt": 4096})
    artifact = download_candidate(run, revision, root, allowed, local_zip, artifact_id)
    data = json.loads((artifact / "candidate.json").read_text())
    if data.get("revision") != revision or any(data.get(k) != v for k, v in declared.items()):
        raise ValueError("Candidate release identity differs from checkout")
    agent_info = inventory(artifact / "agent")
    if agent_info != data.pop("agent_inventory") or agent_info != expected_files:
        raise ValueError("Candidate agent files differ from independently rebuilt inventory")
    hub = artifact / "belt-hub.tar.gz"
    if data.pop("hub") != file_info(hub):
        raise ValueError("Candidate HUB archive differs from CI inventory")
    verify_image_archive(hub, revision, data["docker_image_id"])
    security_gate(artifact)
    return artifact, data


def bind_signing_key(agent, pin):
    """Specialise verified CI bytes only. Each change is covered by a new manifest digest."""
    if not re.fullmatch(r"[a-f0-9]{64}",pin):
        raise ValueError("Invalid signing key pin")
    marker=b"@RO_TRUST_SHA256@"
    paths=("files/usr/lib/owrt-remote/panel-update.sh","install.sh","mobile.sh","recovery.sh")
    for name in paths:
        path=agent/name
        raw=path.read_bytes()
        if raw.count(marker)!=1:
            raise ValueError("Unexpected installation trust template")
        path.write_bytes(raw.replace(marker,pin.encode()))
    for name,base in (("router-update.manifest",agent/"files"),("local.manifest",agent)):
        manifest=agent/name
        output=[]
        for line in manifest.read_bytes().splitlines(keepends=True):
            if re.match(rb"^[0-9a-f]{64} ",line):
                relative=line.split()[-1].decode()
                if Path(relative).is_absolute() or ".." in Path(relative).parts:
                    raise ValueError("Invalid signed inventory path")
                line=hashlib.sha256((base/relative).read_bytes()).hexdigest().encode()+line[64:]
            output.append(line)
        manifest.write_bytes(b"".join(output))


def sign_agent(agent, sequence, signer, pin):
    bind_signing_key(agent, pin)
    manifests = ["local.manifest", "router-update.manifest"]
    if sequence >= 4:
        manifests.append("mobile.sh")
    for name in manifests:
        raw = (agent / name).read_bytes()
        signature = signer.sign(raw)
        signer.public_key().verify(signature, raw)
        (agent / (name + ".sig")).write_bytes(signature)


def public_distribution(agent, metadata, signer, pin, output):
    from cryptography.hazmat.primitives import serialization
    sequence = metadata["sequence"]
    if sequence < 10:
        raise ValueError("This candidate has no public installer")
    public = output / "ro-distribution.pem"
    public.write_bytes(signer.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo))
    if fingerprint(public) != pin:
        raise ValueError("Key differs from the independently pinned distribution key")
    sign_agent(agent, sequence, signer, pin)
    archive(agent, output / "ro-agent.tar.gz")
    manifest = output / "ro-distribution.manifest"
    raw = f"{sequence} {metadata['revision']}\n{file_info(output / 'ro-agent.tar.gz')['sha256']}\n".encode()
    manifest.write_bytes(raw)
    signature = signer.sign(raw)
    signer.public_key().verify(signature, raw)
    (output / "ro-distribution.manifest.sig").write_bytes(signature)
    shutil.copyfile(agent / "public-install.sh", output / "public-install.sh")


def sign_public_candidate(run, revision, key, pin, destination, local_zip=None, artifact_id=None):
    if destination.resolve() != destination or ROOT in destination.parents:
        raise ValueError("Select an offline output directory outside the checkout")
    from ro_trust import key as read_offline_key
    if not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ValueError("Provide the independent public distribution fingerprint")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        root = Path(temp)
        artifact, data = verify_candidate(run, revision, root, local_zip, artifact_id)
        if os.environ.get("RO_TRUST_DIR") or os.environ.get("RO_TRUST_SHA256"):
            if pin == trust_pin(data["sequence"]):
                raise ValueError("HUB installation key cannot sign the public distribution")
        output = root / "public"
        output.mkdir()
        public_distribution(artifact / "agent", data, read_offline_key(key, private=True), pin, output)
        if destination.exists():
            raise FileExistsError(destination)
        output.rename(destination)
        print("Loader SHA256", file_info(destination / "public-install.sh")["sha256"])


def sign_candidate(run, revision, key, destination, local_zip=None, artifact_id=None):
    if destination.resolve() != destination or ROOT in destination.parents:
        raise ValueError("Select an offline output directory outside the checkout")
    from cryptography.hazmat.primitives import serialization

    from ro_trust import key as read_offline_key
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        root = Path(temp)
        artifact, data = verify_candidate(run, revision, root, local_zip, artifact_id)
        hub = artifact / "belt-hub.tar.gz"
        pin = trust_pin(data["sequence"])
        signer = read_offline_key(key, private=True)
        public_key = signer.public_key()
        public = root / "public.pem"
        public.write_bytes(public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        if fingerprint(public) != pin:
            raise ValueError("Signing key differs from the enrolled Router Orchestrator key")
        output = root / "release"
        output.mkdir()
        # Only the reviewed templates are specialised on the offline signer.
        # The two manifests include digests of the specialised files.
        agent = artifact / "agent"
        sign_agent(agent, data["sequence"], signer, pin)
        archive(agent, output / "belt-agent.tar.gz")
        hub.rename(output / hub.name)
        shutil.copyfile(ROOT / "deploy/belt/host-requirements.json", output / "host-requirements.json")
        data["assets"] = {name: file_info(output / name) for name in ASSETS}
        catalog = output / "belt-release.json"
        raw = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
        parse(raw)
        catalog.write_bytes(raw)
        signature = signer.sign(raw)
        verify(raw, signature, public)
        (output / "belt-release.json.sig").write_bytes(signature)
        if destination.exists():
            raise FileExistsError(destination)
        output.rename(destination)


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    pack = commands.add_parser("stage")
    pack.add_argument("--image", required=True)
    gate = commands.add_parser("security-gate")
    gate.add_argument("candidate", type=Path)
    gate.add_argument("--architecture", choices=("amd64","arm64"), default="amd64")
    sign = commands.add_parser("sign")
    sign.add_argument("--key", type=Path, required=True)
    public = commands.add_parser("sign-public")
    public.add_argument("--key", type=Path, required=True)
    public.add_argument("--distribution-pin", required=True)
    check = commands.add_parser("verify-candidate")
    check.add_argument("--cache-root", type=Path, help="Keep the verified original CI ZIP for retention")
    for command in (sign, public, check):
        command.add_argument("--ci-zip", type=Path, help="Original ZIP downloaded from GitHub Actions")
        command.add_argument("--artifact-id", type=int)
        command.add_argument("--run", required=True)
        command.add_argument("--revision", required=True)
    for command in (pack, sign, public, check):
        command.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    if args.action == "stage":
        stage(args.output.absolute(), args.image)
    elif args.action == "security-gate":
        security_gate(args.candidate, args.architecture)
    elif args.action in {"sign", "sign-public"}:
        from ro_trust import SigningKeyError

        try:
            if args.action == "sign-public":
                sign_public_candidate(args.run, args.revision, args.key.absolute(), args.distribution_pin,
                                      args.output.absolute(), args.ci_zip, args.artifact_id)
            else:
                sign_candidate(args.run, args.revision, args.key.absolute(), args.output.absolute(), args.ci_zip, args.artifact_id)
        except SigningKeyError as exc:
            cli.exit(1, f"{exc}\n")
        except KeyboardInterrupt:
            cli.exit(130, "Release signing cancelled\n")
    else:
        with tempfile.TemporaryDirectory(dir=args.output.absolute().parent) as temp:
            artifact, _ = verify_candidate(args.run, args.revision, Path(temp), args.ci_zip, args.artifact_id)
            if args.cache_root:
                from ro_retention import retain_download
                retain_download(args.cache_root.absolute(), Path(temp) / "candidate.zip")
            if args.output.exists():
                raise FileExistsError(args.output)
            artifact.rename(args.output)
