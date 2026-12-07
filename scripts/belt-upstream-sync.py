#!/usr/bin/env python3
"""Verify an upstream release and apply its source delta to the reviewed fork."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "kzolotarev95/luci-app-owrt-remote"
sys.path.insert(0, str(ROOT / "vps"))
from hub_release import FILES, verify, verify_files


def gh_api(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{UPSTREAM}/{endpoint}"]))


def git(*args, cwd=ROOT, **kwargs):
    return subprocess.check_output(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, **kwargs)


def metadata(release, api=gh_api):
    tag = release["tag_name"]
    if release["draft"] or release["prerelease"] or not re.fullmatch(r"v[0-9]+-r[0-9]+", tag):
        raise ValueError("Latest upstream release is not stable")
    ref = api("git/ref/tags/" + tag)["object"]
    obj = ref
    for _ in range(3):
        if not re.fullmatch(r"[a-f0-9]{40}", obj["sha"]):
            raise ValueError("Invalid upstream Git object")
        if obj["type"] == "commit":
            break
        if obj["type"] != "tag":
            raise ValueError("Unexpected upstream tag target")
        obj = api("git/tags/" + obj["sha"])["object"]
    else:
        raise ValueError("Upstream tag nesting exceeds limit")
    assets = {}
    for entry in release["assets"]:
        if entry["name"] in assets or not re.fullmatch("sha256:[a-f0-9]{64}", entry.get("digest") or ""):
            raise ValueError("Duplicate or unsigned-by-digest upstream asset metadata")
        assets[entry["name"]] = entry["digest"]
    if not (set(FILES) | {"hub-release.json", "hub-release.sig"}).issubset(assets):
        raise ValueError("Release asset inventory is incomplete")
    return {"tag": tag, "object": ref["sha"], "commit": obj["sha"], "assets": assets}


def verify_downloads(info, folder, upstream_key):
    payload = {}
    for name in (*FILES, "hub-release.json", "hub-release.sig"):
        path = folder / name
        limit = FILES.get(name, 16384 if name.endswith(".json") else 64)
        if path.stat().st_size > limit:
            raise ValueError(f"Oversized upstream asset {name}")
        blob = path.read_bytes()
        if info["assets"][name] != "sha256:" + hashlib.sha256(blob).hexdigest():
            raise ValueError(f"GitHub asset digest differs: {name}")
        payload[name] = blob
    manifest = verify(payload.pop("hub-release.json"), payload.pop("hub-release.sig"), upstream_key)
    verify_files(manifest, payload)


def release_order(tag):
    return tuple(map(int, tag[1:].split("-r")))


def classify(current, known):
    if current["tag"] == known["tag"]:
        if current != known:
            raise ValueError("Previously reviewed upstream tag or asset was changed")
        return "unchanged"
    if release_order(current["tag"]) <= release_order(known["tag"]):
        raise ValueError("Upstream attempted a downgrade")
    return "new"


def apply_delta(worktree, delta):
    try:
        git("apply", "--index", "--3way", "-", cwd=worktree, input=delta, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as error:
        raise ValueError("Upstream adaptation conflict\n" + error.output.decode(errors="replace")) from None


def run(output):
    known = json.loads((ROOT / "deploy/belt/upstream-lock.json").read_text())
    current = metadata(gh_api("releases/latest"))
    if classify(current, known) == "unchanged":
        # Revalidate the actual release assets even for an already-known tag.
        state = "UNCHANGED"
    else:
        state = "DETECTED"
    git("fetch", "--no-tags", "https://github.com/" + UPSTREAM + ".git", "refs/tags/" + current["tag"])
    if (git("rev-parse", "FETCH_HEAD").decode().strip() != current["object"]
            or git("rev-parse", "FETCH_HEAD^{commit}").decode().strip() != current["commit"]):
        raise ValueError("Upstream Git ref differs from GitHub release metadata")
    with tempfile.TemporaryDirectory() as temp_dir:
        temp = Path(temp_dir)
        for name in (*FILES, "hub-release.json", "hub-release.sig"):
            subprocess.run(["gh", "release", "download", current["tag"], "--repo", UPSTREAM,
                            "--pattern", name, "--dir", temp], check=True)
        verify_downloads(current, temp, ROOT / "vps/update-public-key.pem")
        if git("show", current["commit"] + ":files/etc/owrt-remote/panel-update-public-key.pem") != (
                ROOT / "files/etc/owrt-remote/panel-update-public-key.pem").read_bytes():
            raise ValueError("Upstream router trust key changed")
        # Inspect the incoming inventory and verify its original detached
        # signature without running scripts from the incoming tree.
        router_raw = git("show", current["commit"] + ":router-update.manifest")
        router_sig = git("show", current["commit"] + ":router-update.manifest.sig")
        (temp / "manifest").write_bytes(router_raw)
        (temp / "signature").write_bytes(router_sig)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-rawin", "-inkey",
                        ROOT / "files/etc/owrt-remote/panel-update-public-key.pem",
                        "-in", temp / "manifest", "-sigfile", temp / "signature"], check=True)
        version, revision = release_order(current["tag"])
        if router_raw.decode().splitlines()[:3] != ["OWRT_ROUTER_UPDATE 1", f"version {version}", f"release {revision}"]:
            raise ValueError("The signed router inventory does not identify this upstream release")
        seen = set()
        for line in router_raw.decode().splitlines()[3:]:
            digest, mode, path = line.split()
            if (not re.fullmatch(r"[a-f0-9]{64}", digest) or mode not in {"0644", "0755"}
                    or not re.fullmatch(r"[A-Za-z0-9_./-]+", path) or ".." in Path(path).parts
                    or path.startswith("/") or path in seen):
                raise ValueError("Malformed upstream router inventory")
            seen.add(path)
            blob = git("show", f"{current['commit']}:files/{path}")
            if not path.endswith(".sig"):
                blob = blob.replace(b"\r\n", b"\n")
            if hashlib.sha256(blob).hexdigest() != digest:
                raise ValueError(f"Upstream router manifest mismatch: {path}")
        if state == "UNCHANGED":
            print(f"UNCHANGED {current['tag']} {current['commit']}")
            return
        worktree = temp / "fork"
        git("worktree", "add", "--detach", str(worktree), "HEAD")
        try:
            # Only carry source changes. The workflow which checks/imports
            # them always stays the reviewed fork workflow.
            delta = git("diff", "--binary", known["commit"], current["commit"], "--", ".", ":(exclude).github")
            apply_delta(worktree, delta)
            (worktree / "deploy/belt/upstream-lock.json").write_text(json.dumps(current, indent=2, sort_keys=True) + "\n")
            release = worktree / "deploy/belt/release-input.json"
            data = json.loads(release.read_text())
            version, revision = release_order(current["tag"])
            data.update(sequence=data["sequence"] + 1, upstream_version=version, upstream_release=revision,
                        upstream_tag=current["tag"], upstream_commit=current["commit"])
            release.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
            git("add", "deploy/belt/upstream-lock.json", "deploy/belt/release-input.json", cwd=worktree)
            tree = git("write-tree", cwd=worktree).decode().strip()
            parent = git("rev-parse", "HEAD").decode().strip()
            commit = git("-c", "user.name=Router Orchestrator upstream sync", "-c", "user.email=actions@users.noreply.github.com",
                         "commit-tree", tree, "-p", parent, "-p", current["commit"],
                         "-m", f"Import verified upstream {current['tag']} {current['commit']}", cwd=worktree).decode().strip()
            output.write_text(json.dumps({"tag": current["tag"], "upstream_sha": current["commit"],
                                          "candidate": commit, "base": parent}) + "\n")
        finally:
            git("worktree", "remove", "--force", str(worktree))
    print(f"DETECTED {current['tag']} {current['commit']}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--result", type=Path, required=True)
    args = cli.parse_args()
    try:
        run(args.result)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"BLOCKED: {error}")
