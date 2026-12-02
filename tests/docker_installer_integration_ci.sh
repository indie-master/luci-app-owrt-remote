#!/usr/bin/env bash
# This scenario owns only an ephemeral GitHub-hosted Ubuntu runner.
set -euo pipefail
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ $EUID == 0 && $(uname -m) == x86_64 ]]
sha=$1
scenario=$2
[[ $sha =~ ^[0-9a-f]{40}$ ]]
BASE=/opt/router-orchestrator
SRC=$BASE/src
PRIVATE=$BASE/installation
[[ ! -e "$BASE" && ! -e /var/lib/owrt-remote ]]
[[ -z $(getent passwd roterm) ]]
lab=$(mktemp -d)
trap 'rm -rf -- "$lab"' EXIT
repo=https://raw.githubusercontent.com/indie-master/luci-app-owrt-remote
curl --proto '=https' --fail --show-error --silent --retry 3 "$repo/$sha/docker/install.sh" -o "$lab/install.sh"
docker compose version
systemctl start ssh
nginx -V
systemctl stop nginx
rm -f /etc/nginx/sites-enabled/default

ca="$lab/ca.crt"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=installer-ci \
  -keyout "$lab/ca.key" -out "$ca" 2>/dev/null
for name in one two panel wrong; do
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$name.ro.test" \
    -keyout "$lab/$name.key" -out "$lab/$name.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s.ro.test\nextendedKeyUsage=serverAuth\n' "$name" > "$lab/extension"
  openssl x509 -req -in "$lab/$name.csr" -CA "$ca" -CAkey "$lab/ca.key" -CAcreateserial \
    -days 30 -extfile "$lab/extension" -out "$lab/$name.crt" 2>/dev/null
done
mkdir "$lab/wrong-ca"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=wrong-issuer \
  -keyout "$lab/wrong-ca/key" -out "$lab/wrong-ca/ca.crt" 2>/dev/null
openssl rand -hex 24 | tr -d '\n' > "$lab/password"
port=443
mode=$scenario
if [[ $scenario == external-stream ]]; then
  port=18743
  cat >> /etc/nginx/nginx.conf <<EOF
stream {
  map \$ssl_preread_server_name \$legacy_target {
    default 127.0.0.1:$port;
  }
  server {
    listen 443 reuseport;
    ssl_preread on;
    proxy_pass \$legacy_target;
  }
}
EOF
elif [[ $scenario == http-migration ]]; then
  mode=external-stream
fi

if [[ $scenario != standalone ]]; then
  for name in one two; do
    bind=443
    if [[ $port != 443 ]]; then
      bind="127.0.0.1:$port"
    fi
    cat > "/etc/nginx/conf.d/$name.conf" <<EOF
server {
  listen 80;
  listen $bind ssl;
  server_name $name.ro.test;
  ssl_certificate $lab/$name.crt;
  ssl_certificate_key $lab/$name.key;
  location / { return 200 "$name legacy service"; }
  location = /source { return 200 "\$remote_addr"; }
}
EOF
  done
  nginx -t
  systemctl start nginx
fi

sha256sum /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf > "$lab/legacy.sha256" 2>/dev/null || {
  sha256sum /etc/nginx/nginx.conf > "$lab/legacy.sha256"
}
nginx_old() {
  local name
  for name in one two; do
    [[ $(curl -fsS --noproxy '*' --resolve "$name.ro.test:80:127.0.0.1" "http://$name.ro.test/") == "$name legacy service" ]]
    [[ $(curl -fsS --noproxy '*' --cacert "$ca" --resolve "$name.ro.test:443:127.0.0.1" "https://$name.ro.test/") == "$name legacy service" ]]
    [[ $(curl -fsS --noproxy '*' --cacert "$ca" --resolve "$name.ro.test:443:127.0.0.1" "https://$name.ro.test/source") == 127.0.0.1 ]]
    if [[ $scenario == http-migration ]]; then
      [[ $(curl -fsS --noproxy '*' --interface 127.0.0.2 --cacert "$ca" --resolve "$name.ro.test:443:127.0.0.1" "https://$name.ro.test/source") == 127.0.0.2 ]]
    fi
  done
}

boot() {
  sh "$lab/install.sh" --unified "$sha" --non-interactive "$@"
}
options=(--mode "$mode" --host panel.ro.test --cert "$lab/panel.crt" --key "$lab/panel.key"
         --owner cicheck --owner-password-file "$lab/password" --ca-file "$ca")
approvals=(--approve-nginx-reload)
if [[ $scenario == http-migration ]]; then
  approvals+=(--approve-http-migration)
fi

boot --preflight --mode "$mode" --host panel.ro.test
[[ ! -e "$BASE" ]]
if [[ $scenario != standalone ]]; then
  nginx_old
  if boot --preflight --mode "$mode" --host one.ro.test >"$lab/conflict" 2>&1; then
    echo "Expected existing SNI collision"
    exit 1
  fi
  grep -F 'SNI conflict' "$lab/conflict"
  sha256sum -c "$lab/legacy.sha256"
  [[ ! -e "$BASE" ]]
fi

if [[ $scenario == http-migration ]]; then
  if boot "${options[@]}" --approve-nginx-reload >"$lab/approval" 2>&1; then
    echo "Expected independent migration approval"
    exit 1
  fi
  grep -F 'Approval requires --approve-http-migration' "$lab/approval"
  sha256sum -c "$lab/legacy.sha256"
  nginx_old
fi
if [[ $scenario == external-stream ]]; then
  if boot "${options[@]}" "${approvals[@]}" --ca-file "$lab/wrong-ca/ca.crt" >"$lab/rollback" 2>&1; then
    echo "Expected post-reload panel verification failure"
    exit 1
  fi
  cat "$lab/rollback"
  grep -F 'Public HTTPS, Verifier or WSS readiness failed' "$lab/rollback"
  [[ ! -e "$PRIVATE/nginx-journal.json" && ! -e "$PRIVATE/nginx-stream.conf" ]]
  sha256sum -c "$lab/legacy.sha256"
  nginx_old
fi

boot "${options[@]}" "${approvals[@]}"
[[ $(git -C "$SRC" rev-parse HEAD) == "$sha" ]]
boot
systemctl is-active router-orchestrator-host-adapter.service router-orchestrator-xray-watchdog.timer router-orchestrator-terminal.timer
curl -fsS --noproxy '*' --cacert "$ca" --resolve 'panel.ro.test:443:127.0.0.1' https://panel.ro.test/health
curl -fsS --noproxy '*' --cacert "$ca" --resolve 'panel.ro.test:443:127.0.0.1' \
  https://panel.ro.test/login -o "$lab/login.html"
grep -q 'action="/login"' "$lab/login.html"
docker exec -i router-orchestrator-managed-hub python -c '
from importlib import import_module
import sys
hub = import_module("owrt-remote-hub")
assert hub.current_username() == "cicheck"
assert hub.verify_password_login("cicheck", sys.stdin.read())[0] is True
print("Owner credential verified")
' < "$lab/password"
if [[ $scenario != standalone ]]; then
  nginx_old
fi
if [[ $scenario == http-migration ]]; then
  nginx -T 2>"$lab/nginx-syntax" > "$lab/nginx-dump"
  [[ $(awk '$1 == "listen" && $2 == "443" {print}' "$lab/nginx-dump" | wc -l) == 1 ]]
  grep -F 'listen 443 reuseport' "$lab/nginx-dump"
fi

record=$PRIVATE/installer.json
before=$(sha256sum "$record")
docker restart router-orchestrator-managed-hub
systemctl start router-orchestrator-terminal.service
boot
[[ $before == "$(sha256sum "$record")" ]]
if [[ $scenario == standalone ]]; then
  # Exercise the real update with a source-exact second image. Its local
  # fixture commit never leaves this runner.
  git clone --quiet --no-hardlinks "$SRC" "$lab/update"
  printf '\n# Isolated installer lifecycle fixture.\n' >> "$lab/update/vps/owrt-remote-hub.py"
  git -C "$lab/update" -c user.name='Installer CI' -c user.email=installer-ci@example.invalid \
    commit --quiet -am 'Change the test HUB image identity'
  candidate=$(git -C "$lab/update" rev-parse HEAD)
  PYTHONDONTWRITEBYTECODE=1 python3 "$lab/update/docker/install_unified.py" "$candidate" \
    --non-interactive --action update --approve-update
  [[ $(git -C "$SRC" rev-parse HEAD) == "$candidate" ]]
  boot --action rollback
  [[ $(git -C "$SRC" rev-parse HEAD) == "$sha" ]]
fi
boot --action uninstall --approve-remove --approve-nginx-reload
[[ -z $(docker ps -aq --filter label=com.docker.compose.project=router-orchestrator-managed) ]]
[[ -z $(getent passwd roterm) && ! -e "$BASE/terminal-home" ]]
if systemctl is-active --quiet router-orchestrator-host-adapter.service; then
  echo "Host Adapter is still active after uninstall"
  exit 1
fi
ls "$PRIVATE"/backups/*.tar.gz
if [[ $scenario != standalone ]]; then
  sha256sum -c "$lab/legacy.sha256"
  nginx_old
fi
