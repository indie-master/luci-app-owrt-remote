#!/usr/bin/env bash
# All service ports live in a single private, --network none namespace.
set -euo pipefail

bridge=${1:?transition HUB image}
candidate=${2:?v126 HUB image}
uci=${3:?compiled OpenWrt UCI executable}
busybox=${4:?BusyBox executable with ash}
baseline=${5:-}
base=7ff2cf43e2b400f1858d33a497110e2e161b4294
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
scratch=$(mktemp -d)
fixture="$scratch/fixture"
runner=
hub=
volume=
fixture_image=
cleanup() {
  local result=$?
  trap - EXIT
  if [[ -n $hub ]]; then
    if (( result )); then
      docker inspect -f '{{.State.Status}} {{.State.Error}} {{.State.ExitCode}}' "$hub" >&2 || true
      docker logs "$hub" >&2 || true
      docker exec "$runner" ss -lnt >&2 || true
    fi
    docker rm -f "$hub" >/dev/null || true
  fi
  if [[ -n $runner ]]; then docker rm -f "$runner" >/dev/null || true; fi
  if [[ -n $volume ]]; then docker volume rm "$volume" >/dev/null || true; fi
  if [[ -n $fixture_image ]]; then docker image rm "$fixture_image" >/dev/null || true; fi
  rm -rf -- "$scratch"
  exit "$result"
}
trap cleanup EXIT
mkdir -p "$fixture/bin"
git -C "$root" show "$base:vps/owrt-remote-hub.py" > "$fixture/old.py"
git -C "$root" show "$base:files/usr/sbin/owrt-remote" > "$fixture/owrt-remote"
cp "$root/files/usr/sbin/owrt-remote" "$fixture/agent-v126"
git -C "$root" show "$base:files/usr/lib/owrt-remote/wan.sh" > "$fixture/wan.sh"
git -C "$root" show 8975bf62f7dde46980c5bfea1642e6238d916ded:files/usr/sbin/owrt-remote > "$fixture/agent-unmarked"
echo "8aef149674645cc3bb24dae8b9d0a3ccb59ea065906616dba8f64398e390f8d2  $fixture/agent-unmarked" | sha256sum -c
openssl genpkey -algorithm Ed25519 -out "$scratch/test-key"
openssl pkey -in "$scratch/test-key" -pubout -out "$fixture/test-public.pem"
previous="$scratch/baseline"
git -C "$root" worktree add --detach "$previous" e2efaf4a615efd52bb788a7c5ef3d9b97ef21deb
deployed="$scratch/deployed"
git -C "$root" worktree add --detach "$deployed" 990ed6897bdaf0c3208c37b746b048e16ff39f87
installed="$scratch/installed"
git -C "$root" worktree add --detach "$installed" 5b3aff578c83d4965a26f05da8dde3ab766f0fca
fifth="$scratch/sequence-five"
git -C "$root" worktree add --detach "$fifth" 87f77c1eb7c03e47ea3391cb5e358d97ab13461c
sixth="$scratch/sequence-six"
git -C "$root" worktree add --detach "$sixth" 2ca5ddffabe2def78d3089ac2ff44011a3ec6f08
seventh="$scratch/sequence-seven"
git -C "$root" worktree add --detach "$seventh" 78e3fbdf706d2ea7e6312d9570c4330c781b656f
eighth="$scratch/sequence-eight"
git -C "$root" worktree add --detach "$eighth" bd0dd7ebb06f39fdd953d16d0904d34d8ad08830
ninth="$scratch/sequence-nine"
git -C "$root" worktree add --detach "$ninth" 519d58c534b0ef2f4fcde5e23aeb6f16db33cb27
tenth="$scratch/sequence-ten"
git -C "$root" worktree add --detach "$tenth" d7e5c7fab017faa6535e4fe9c199b93f4fd83412
python3 - "$previous" "$deployed" "$installed" "$fifth" "$sixth" "$seventh" "$eighth" "$ninth" "$tenth" "$root" "$fixture" "$scratch/test-key" <<'PYTHON'
import runpy, subprocess, sys
from pathlib import Path
previous, deployed, installed, fifth, sixth, seventh, eighth, ninth, tenth, current, fixture, key = map(Path, sys.argv[1:])
for tree, number in ((previous, 2), (deployed, 3), (installed, 4), (fifth, 5), (sixth, 6), (seventh, 7), (eighth, 8), (ninth, 9), (tenth, 10), (current, 11)):
    builder = runpy.run_path(str(tree / "scripts/prepare-belt-v126-agent.py"))
    stage = fixture / f"seq{number}"
    revision = subprocess.check_output(["git", "-C", tree, "rev-parse", "HEAD"], text=True).strip()
    options = {}
    if number >= 6:
        import hashlib
        public = subprocess.check_output(["openssl","pkey","-in",key,"-pubout","-outform","DER"])
        options["signing_pin"] = hashlib.sha256(public).hexdigest()
    builder["prepare_bundle"](stage, number, revision, **options)
    if (stage / "mobile.sh").exists():
        builder["sign"](key, stage / "mobile.sh")
    for name in ("local.manifest", "router-update.manifest"):
        builder["sign"](key, stage / name)
PYTHON
git -C "$root" worktree remove "$previous"
git -C "$root" worktree remove "$deployed"
git -C "$root" worktree remove "$installed"
git -C "$root" worktree remove "$fifth"
git -C "$root" worktree remove "$sixth"
git -C "$root" worktree remove "$seventh"
git -C "$root" worktree remove "$eighth"
git -C "$root" worktree remove "$ninth"
git -C "$root" worktree remove "$tenth"
ln -s busybox "$fixture/bin/ash"
install -m 755 "$uci" "$fixture/bin/uci"
install -m 755 "$busybox" "$fixture/bin/busybox"
cp "$root/tests/belt_token_rollover_fixture.py" "$root/tools/"{set_belt_agent_token.sh,migrate_belt_agent_tokens.py} "$fixture"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$fixture/key.pem" -out "$fixture/cert.pem" 2>/dev/null
# The TLS private key here is ephemeral synthetic fixture data.
chmod -R a+rX "$fixture"
fixture_image="owrt-belt-ssh-fixture:${scratch##*.}"
docker build --build-arg "HUB_FIXTURE=$candidate" -t "$fixture_image" -f - "$fixture" <<'DOCKERFILE'
ARG HUB_FIXTURE=python:3.10-slim
FROM ${HUB_FIXTURE}
USER 0:0
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
  && rm -rf /var/lib/apt/lists/* \
  && printf '%s\n' 'root:fixture-openwrt-password' | chpasswd \
  && mkdir -p /run/sshd && ln -s /fixture/bin/uci /usr/local/bin/uci
DOCKERFILE
volume=$(docker volume create)
common=(--read-only --mount "type=volume,source=$volume,target=/var/lib/owrt-remote"
  -v "$fixture:/fixture:ro" -e OWRT_REMOTE_RUNTIME=docker
  -e PYTHONPATH=/opt/owrt-remote -e OWRT_REMOTE_PUBLIC_URL=https://127.0.0.1:18443)
runner=$(docker run -d --network none --user 0:0 --tmpfs /tmp:mode=1777 --tmpfs /etc/config:mode=0755 --tmpfs /run:mode=0755 \
  "${common[@]}" --entrypoint sleep "$fixture_image" infinity)
docker exec "$runner" python /fixture/belt_token_rollover_fixture.py prepare

run_phase() {
  local phase=$1 image=$2 source=$3
  hub=$(docker run -d --network "container:$runner" --tmpfs /tmp:mode=1777 \
    --cap-drop ALL --security-opt=no-new-privileges "${common[@]}" \
    "$image" python "$source" serve --host 127.0.0.1 --port 18088 --tls-ports 18443 \
    --tls-cert /fixture/cert.pem --tls-key /fixture/key.pem)
  docker exec "$runner" python /fixture/belt_token_rollover_fixture.py "$phase"
  if [[ $phase == v126 || $phase == rollback ]]; then
    docker exec "$hub" python /opt/owrt-remote/belt_token_bridge.py status >/dev/null
  fi
  docker stop -t 2 "$hub" >/dev/null
  docker rm "$hub" >/dev/null
  hub=
}

run_phase old "$bridge" /fixture/old.py
if [[ -n $baseline ]]; then run_phase baseline "$baseline" /opt/owrt-remote/owrt-remote-hub.py; fi
run_phase v126 "$candidate" /opt/owrt-remote/owrt-remote-hub.py
if [[ -n $baseline ]]; then run_phase previous "$baseline" /opt/owrt-remote/owrt-remote-hub.py; fi
run_phase rollback "$bridge" /opt/owrt-remote/owrt-remote-hub.py
