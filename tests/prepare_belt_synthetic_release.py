"""Exercise discovery and adaptation without publishing a fake upstream tag."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


def main(worktree):
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("belt_synthetic_sync", root / "scripts/belt-upstream-sync.py")
    sync = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sync)
    lock = worktree / "deploy/belt/upstream-lock.json"
    previous = json.loads(lock.read_text())
    version, revision = sync.release_order(previous["tag"])
    # Import the one synthetic source change through the same three-way gate.
    panel = "files/usr/share/owrt-remote/panel-version"
    new = f"{version} {revision + 1}"
    (worktree / panel).write_text(new + "\n")
    delta = sync.git("diff", "--binary", "--", panel, cwd=worktree)
    sync.git("restore", "--", panel, cwd=worktree)
    synthetic = subprocess.check_output(["git", "hash-object", "--stdin"], input=delta, cwd=worktree).decode().strip()
    tag = f"v{version}-r{revision + 1}"
    fake_api = {"git/ref/tags/" + tag: {"object": {"type": "commit", "sha": synthetic}}}
    # The source deltas and version metadata are synthetic, so reuse only
    # the shape of the already verified upstream asset metadata here.
    info = sync.metadata({"tag_name": tag, "prerelease": False, "draft": False,
                          "assets": [{"name": name, "digest": value} for name, value in previous["assets"].items()]},
                         fake_api.__getitem__)
    if sync.classify(info, previous) != "new":
        raise RuntimeError("Synthetic next upstream tag was not discovered")
    sync.apply_delta(worktree, delta)
    lock.write_text(json.dumps(info, indent=2, sort_keys=True) + "\n")
    release = worktree / "deploy/belt/release-input.json"
    data = json.loads(release.read_text())
    data.update(sequence=data["sequence"] + 1, upstream_version=version, upstream_release=revision + 1,
                upstream_tag=tag, upstream_commit=synthetic)
    release.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
