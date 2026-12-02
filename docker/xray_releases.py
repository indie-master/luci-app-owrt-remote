#!/usr/bin/env python3
"""Fetch stable Xray releases and prepare a pinned, local Docker candidate.

No auto-update. The fetched image is never started on production ports and
its tag cannot be supplied from untrusted web content.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.request
import urllib.error

RELEASES = "https://api.github.com/repos/XTLS/Xray-core/releases?per_page=10"
TAG_RELEASE = "https://api.github.com/repos/XTLS/Xray-core/releases/tags/"
ASSET_BASE = "https://github.com/XTLS/Xray-core/releases/download/"
VERSION = re.compile(r"^v([0-9]{1,4}\.[0-9]{1,3}\.[0-9]{1,3})$")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REGISTRY = "ghcr.io/xtls/xray-core"
STAGED = Path("/opt/router-orchestrator/data/xray-candidates")
MAX_BYTES = 4 * 1024 * 1024


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def version_key(tag):
    require(isinstance(tag, str) and VERSION.fullmatch(tag), "Invalid Xray version")
    return tuple(map(int, tag[1:].split(".")))


class NoReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("Unexpected GitHub releases redirect")


def read_release_document(url, *, strict=False):
    request = urllib.request.Request(
        url, headers={"Accept": "application/vnd.github+json",
                      "User-Agent": "Router-Orchestrator-release-checker"})
    open_url = urllib.request.urlopen
    if strict:
        open_url = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoReleaseRedirect()).open
    with open_url(request, timeout=8) as response:
        require(response.status == 200 and response.geturl() == request.full_url,
                "GitHub releases unavailable")
        raw = response.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES, "GitHub release document exceeds limit")
    return json.loads(raw)


def release_entry(item):
    if not isinstance(item, dict) or item.get("draft") is not False:
        return None
    tag, date, testing = (item.get(key) for key in ("tag_name", "published_at", "prerelease"))
    if (isinstance(tag, str) and VERSION.fullmatch(tag) and type(testing) is bool and
            isinstance(date, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", date)):
        return {"version": tag, "published_at": date, "testing": testing}
    return None


def release_assets(item, tag):
    assets = item.get("assets")
    require(isinstance(assets, list) and len(assets) <= 256, "Invalid release assets")
    result = {}
    for asset in assets:
        require(isinstance(asset, dict), "Invalid release asset")
        name = asset.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"Xray-linux-[\w.-]+\.zip(?:\.dgst)?", name, re.ASCII):
            continue
        url = ASSET_BASE + tag + "/" + name
        size = asset.get("size")
        require(name not in result and asset.get("browser_download_url") == url
                and type(size) is int and size > 0, "Invalid official Linux release asset")
        result[name] = {"url": url, "size": size, "digest": asset.get("digest")}
    return result


def release_for_tag(tag):
    version_key(tag)
    item = read_release_document(TAG_RELEASE + tag, strict=True)
    entry = release_entry(item)
    require(entry is not None and entry["version"] == tag, "Release tag metadata mismatch")
    return {**entry, "assets": release_assets(item, tag)}


def release_catalog(*, include_assets=False):
    entries = {}
    for page in range(1, 4):
        items = read_release_document(RELEASES + "&page=" + str(page), strict=include_assets)
        require(isinstance(items, list) and len(items) <= 10, "Invalid releases document")
        for item in items:
            entry = release_entry(item)
            if entry:
                tag = entry["version"]
                if include_assets:
                    entry["assets"] = release_assets(item, tag)
                entries.setdefault(tag, entry)
        if len(items) < 10:
            break
    require(any(not item["testing"] for item in entries.values()), "No published stable releases")
    return sorted(entries.values(), key=lambda item: version_key(item["version"]), reverse=True)


def stable_release_tags():
    try:
        return [item["version"] for item in release_catalog() if not item["testing"]]
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            raise RuntimeError(f"GitHub API denied request or rate limit reached (HTTP {exc.code})") from None
        raise RuntimeError(f"GitHub release API HTTP {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise RuntimeError("GitHub release lookup unavailable") from exc


def command(*args, timeout=180):
    import manager as m

    return subprocess.run(("/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *args[1:]),
                          env=m.local_docker_env(), pass_fds=m.inherited_lock(),
                          capture_output=True, text=True, timeout=timeout)


def prepare(version):
    raise RuntimeError("Core preparation requires a managed unified Docker stack")


def prepare_candidate(version, lifecycle, *, staged=None, tags=None, testing=False):
    if tags is None:
        tags = stable_release_tags()
    require(version in tags, "requested version is not a published GitHub release in the selected channel")
    tag = version[1:]
    official = REGISTRY + ":" + tag
    local = "router-orchestrator-xray:" + tag
    pulled = command("docker", "pull", "--platform", "linux/amd64", official,
                     timeout=240)
    require(pulled.returncode == 0, "official OCI image unavailable for release tag")
    details = command("docker", "image", "inspect", official)
    require(details.returncode == 0, "official image inspection failed")
    metadata, = json.loads(details.stdout)
    digest = metadata.get("Id", "")
    require(metadata.get("Architecture") == "amd64" and metadata.get("Os") == "linux"
            and DIGEST.fullmatch(digest), "unexpected image platform or digest")
    pinned_refs = {ref for ref in metadata.get("RepoDigests") or []
                   if ref.startswith(REGISTRY + "@")
                   and DIGEST.fullmatch(ref.split("@", 1)[1])}
    require(len(pinned_refs) == 1, "official registry digest unavailable or ambiguous")
    pinned, = pinned_refs
    verified = command("docker", "pull", "--platform", "linux/amd64", pinned, timeout=240)
    require(verified.returncode == 0, "official pinned image unavailable")
    inspected = command("docker", "image", "inspect", "--format", "{{.Id}}", pinned)
    require(inspected.returncode == 0 and inspected.stdout.strip() == digest,
            "official image digest mismatch")
    # All executable checks and local tagging refer to the verified image ID.
    result = command("docker", "run", "--rm", "--pull", "never", "--network", "none",
                     "--cap-drop", "ALL", digest, "version", timeout=35)
    fields = result.stdout.splitlines()[0].split() if result.stdout else []
    require(result.returncode == 0 and fields[:2] == ["Xray", tag],
            "official image version does not match selected release")
    lifecycle.candidate_test(digest)
    # A repeated prepare may refresh a manifest for the same image, but
    # must never replace a retained version tag with different bytes.
    current = command("docker", "image", "inspect", "--format", "{{.Id}}", local)
    require(current.returncode != 0 or current.stdout.strip() == digest,
            "local version tag already points to a different image")
    tagged = command("docker", "tag", digest, local)
    require(tagged.returncode == 0, "verified image could not be tagged")
    if staged is None:
        staged = STAGED
    staged.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = staged / (tag + ".json")
    document = {"version": version, "image": local, "image_id": digest,
                "official_image": official, "official_digest_ref": pinned, "validation": "config-only",
                "live_routers_verified": False, "testing": testing}
    lifecycle.atomic(destination, (json.dumps(document, indent=2) + "\n").encode())
    print(json.dumps(document, indent=2))
    print("CANDIDATE PREPARED: do not treat config-only validation as live router acceptance")
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["list", "prepare"])
    parser.add_argument("--version", help="vNN.NN.NN (default: latest stable)")
    args = parser.parse_args()
    if args.action == "list":
        print("\n".join(stable_release_tags()))
        return
    prepare(args.version or stable_release_tags()[0])


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("RELEASE PREPARATION ERROR:", exc, file=sys.stderr)
        sys.exit(1)
