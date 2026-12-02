# Переход Belt на индивидуальные токены агентов

Штатная миграция upstream рассчитана на подписанную установку компонентов агента и смену TLS-профиля через `hub_fleet_entry.py`. В v126-r10 готовность к этому пути выключена. Старые endpoints миграции отвечают HTTP 410. Для Docker Belt используется временный HUB на базе `7ff2cf43e2b400f1858d33a497110e2e161b4294` с формулой токенов из [кандидата v126-r10](https://github.com/indie-master/luci-app-owrt-remote/tree/fb06ee5c8c4bfbec51b159ea948a2472386a2323).

Первый запуск сохраняет список активных пар ID и VLESS UUID, допускаемых к прежнему общему токену. Первый успешный HTTPS heartbeat с индивидуальным токеном в той же транзакции SQLite закрывает общий токен для этой пары и фиксирует время подтверждения. Новые роутеры получают только индивидуальные токены. Оба вида авторизации применяются к Global Logs в переходном HUB. Пакеты журнала сами по себе не подтверждают смену токена. SQLite, `agent.token` или прежнее назначение `OWRT_REMOTE_AGENT_TOKEN`, а также `agent-credentials-v2.key` образуют единое состояние перехода.

## 1. Окно и исходные проверки

Команды изменения выполняет оператор после отдельного согласования окна. Работайте через отдельную SSH или rescue-консоль Belt с действующим HOLD. Зафиксируйте список текущих роутеров, их UUID и reverse-порты, heartbeat, LuCI и SSH. Запретите одновременное изменение состава роутеров, конфигурации UCI и HUB. Используйте существующий HTTPS origin Belt и убедитесь, что существующий nginx передаёт `X-Forwarded-Proto` от своего TLS listener, а HTTP порт HUB доступен только на loopback.

Нужны root-ключи для действующих reverse SSH и предварительно проверенный файл `/root/belt-router-known_hosts`. Записи используют `[127.0.0.1]:<reverse SSH порт>` и сверенные host keys роутеров. Закрепите идентичность через уже доверенный канал. На роутере нужны текущие `owrtremote.main.enabled=1`, канонический HTTPS `hub_url`, `uci`, `flock`, `sha256sum` и чистый UCI. Агент получает новое значение при следующем обычном heartbeat. Кандидат не требует установки IPK или перезапуска агента.

## 2. Сборка и замена только HUB

Укажите полный SHA ветки `feature/belt-token-bridge`, для которого прошёл workflow **Belt agent token rollover**. Сборка выполняется из отдельного checkout. Используйте существующий production Compose Belt как источник всех параметров запуска.

```bash
set -euo pipefail
umask 077
ROOT=/opt/router-orchestrator
SRC="$ROOT/server-candidates/belt-token-bridge"
BRIDGE_SHA=ПОЛНЫЙ_ПРОВЕРЕННЫЙ_SHA
[[ $BRIDGE_SHA =~ ^[a-f0-9]{40}$ ]]
git clone --no-checkout --single-branch --branch feature/belt-token-bridge \
  https://github.com/indie-master/luci-app-owrt-remote.git "$SRC"
git -C "$SRC" checkout --detach "$BRIDGE_SHA"
[[ $(git -C "$SRC" rev-parse HEAD) == "$BRIDGE_SHA" && -z $(git -C "$SRC" status --porcelain) ]]
BRIDGE_SOURCE=$(sha256sum "$SRC/vps/owrt-remote-hub.py" | cut -d' ' -f1)
BRIDGE_TAG=router-orchestrator-hub:belt-token-bridge-${BRIDGE_SHA:0:12}
docker build --platform linux/amd64 -f "$SRC/docker/hub/Dockerfile" \
  --build-arg HUB_GIT_SHA="$BRIDGE_SHA" --build-arg HUB_SOURCE_SHA256="$BRIDGE_SOURCE" -t "$BRIDGE_TAG" "$SRC"
BRIDGE_IMAGE=$(docker image inspect -f '{{.Id}}' "$BRIDGE_TAG")
[[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$BRIDGE_IMAGE") == "$BRIDGE_SHA" ]]
[[ $(docker image inspect -f '{{index .Config.Labels "org.router-orchestrator.hub-source-sha256"}}' "$BRIDGE_IMAGE") == "$BRIDGE_SOURCE" ]]
```

Сохраните проверенную остановочную копию состояния и образа. Выполните блок в одной root-сессии.

```bash
unset RO_HUB_IMAGE COMPOSE_FILE COMPOSE_PROJECT_NAME
HUB=router-orchestrator-hub
BELT_TAG=router-orchestrator-hub:unified-7ff2cf43e2b4
[[ $(docker inspect -f '{{.Config.Image}}' "$HUB") == "$BELT_TAG" ]]
PREVIOUS_IMAGE=$(docker inspect -f '{{.Image}}' "$HUB")
STATE=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/owrt-remote"}}{{.Source}}{{end}}{{end}}' "$HUB")
[[ $STATE == "$ROOT/data" && -d $STATE && ! -L $STATE ]]
[[ -f $STATE/.xray-maintenance-hold && ! -L $STATE/.xray-maintenance-hold ]]
CHECKPOINT=$(mktemp -d "$ROOT/belt-token-checkpoint.XXXXXXXX")
install -m 0600 "$ROOT/.env" "$CHECKPOINT/previous.env"
sha256sum "$STATE/.xray-maintenance-hold" /etc/xray/owrt-remote.json "$ROOT/docker-compose.yml" > "$CHECKPOINT/invariants.sha256"
docker inspect -f '{{.Id}} {{.Image}} {{.State.Pid}}' router-orchestrator-xray router-orchestrator-nginx > "$CHECKPOINT/peers"
printf '%s\n' "$PREVIOUS_IMAGE" "$BRIDGE_IMAGE" > "$CHECKPOINT/images"
docker image save -o "$CHECKPOINT/previous-image.tar" "$PREVIOUS_IMAGE"
docker image save -o "$CHECKPOINT/bridge-image.tar" "$BRIDGE_IMAGE"
python3 - "$CHECKPOINT" "$BRIDGE_IMAGE" <<'PY'
from pathlib import Path
import re, sys
directory, image = Path(sys.argv[1]), sys.argv[2]
assert re.fullmatch(r"sha256:[a-f0-9]{64}", image)
old = (directory / "previous.env").read_text()
new, count = re.subn(r"(?m)^RO_HUB_IMAGE=.*$", f"RO_HUB_IMAGE={image}", old)
assert count == 1, "Confirm the live Compose configuration first"
(directory / "bridge.env").write_text(new)
PY
compose_at() {
  local settings=$1
  shift
  docker compose --project-directory "$ROOT" -f "$ROOT/docker-compose.yml" --env-file "$settings" "$@"
}
for phase in previous bridge; do
  compose_at "$CHECKPOINT/$phase.env" config --format json > "$CHECKPOINT/$phase.json"
done
python3 - "$CHECKPOINT" "$BRIDGE_IMAGE" <<'PY'
from pathlib import Path
import json, sys
directory, image = Path(sys.argv[1]), sys.argv[2]
old, new = (json.loads((directory / f"{name}.json").read_text()) for name in ("previous", "bridge"))
assert new["services"]["hub"]["image"] == image
old["services"]["hub"]["image"] = image
assert old == new, "Compose must change only the HUB image"
PY
compose_at "$CHECKPOINT/previous.env" stop hub
tar --acls --xattrs --numeric-owner --one-file-system -C "$STATE" -cpf "$CHECKPOINT/state.tar" .
mkdir -m 0700 "$CHECKPOINT/restore-check"
tar --acls --xattrs --numeric-owner -xpf "$CHECKPOINT/state.tar" -C "$CHECKPOINT/restore-check"
diff -qr --no-dereference "$STATE" "$CHECKPOINT/restore-check"
python3 - "$CHECKPOINT/restore-check/hub.db" <<'PY'
from pathlib import Path
import sqlite3, sys
with sqlite3.connect(Path(sys.argv[1]).as_uri() + '?mode=ro', uri=True) as db:
    assert db.execute('pragma integrity_check').fetchall() == [('ok',)]
    assert db.execute("select 1 from sqlite_master where name='router_logs'").fetchone()
PY
sha256sum "$CHECKPOINT/state.tar" "$CHECKPOINT/"*-image.tar > "$CHECKPOINT/archives.sha256"
compose_at "$CHECKPOINT/bridge.env" up -d --no-deps --no-build --pull never --force-recreate hub
[[ $(docker inspect -f '{{.Image}}' "$HUB") == "$BRIDGE_IMAGE" ]]
curl -fsS --retry 20 --retry-connrefused 'http://127.0.0.1:8088/health?panel-update=1' |
  python3 -c 'import json,sys; p=json.load(sys.stdin); assert p["ok"] and p["revision"]==sys.argv[1]' "$BRIDGE_SOURCE"
sha256sum -c "$CHECKPOINT/invariants.sha256"
docker inspect -f '{{.Id}} {{.Image}} {{.State.Pid}}' router-orchestrator-xray router-orchestrator-nginx | diff - "$CHECKPOINT/peers"
python3 "$SRC/tools/migrate_belt_agent_tokens.py" status
```

Сверьте исходные Heartbeat, LuCI, SSH и Global Logs. При ошибке до первой попытки изменения токена верните исходный образ:

```bash
compose_at "$CHECKPOINT/previous.env" up -d --no-deps --no-build --pull never --force-recreate hub
[[ $(docker inspect -f '{{.Image}}' "$HUB") == "$PREVIOUS_IMAGE" ]]
```

После проверки переходного HUB закрепите его локальный ID в рабочем `.env` перед началом смены токенов:

```bash
cmp -s "$ROOT/.env" "$CHECKPOINT/previous.env"
pending=$(mktemp "$ROOT/.env.belt.XXXXXXXX")
install -m 0600 "$CHECKPOINT/bridge.env" "$pending"
mv -T -- "$pending" "$ROOT/.env"
sync -f "$ROOT"
```

## 3. Поочерёдная смена

```bash
sudo python3 /opt/router-orchestrator/server-candidates/belt-token-bridge/tools/migrate_belt_agent_tokens.py migrate \
  --known-hosts /root/belt-router-known_hosts --identity /root/belt-router-ssh-key
```

Для пилота добавьте `--router ID`. Утилита проверяет ключ хоста, UUID для LuCI и SSH, текущий URL, состояние агента и хеш общего токена. Она меняет только `hub_token` через временный UCI каталог на том же разделе и атомарную замену файла. Токен передаётся по stdin. Затем утилита ждёт подтверждения от сервера перед переходом к следующему роутеру. `--wait` задаёт время ожидания от 10 до 300 секунд.

Недоступный reverse SSH пропускается. Роутер может продолжать прежний heartbeat до своей миграции. Верните его в строй и повторите ту же команду. Если SSH ответ потерялся после возможной записи или heartbeat не пришёл, кампания приостанавливается. Оставьте переходный HUB на текущем состоянии и повторите команду с тем же ключом и SQLite. Повтор безопасен после уже записанного токена или подтверждения. Парольный SSH без доверенного ключа, HTTP URL и расходящиеся UUID требуют отдельного восстановления доступа или сверки. Допуск к v126 требуется для каждого активного роутера, включая временно выключенные.

После **первой попытки** изменить токен исходный образ 7ff2cf43 исключается из штатного отката. Резервный образ — переходный HUB на актуальной базе и оригинальном `agent-credentials-v2.key`. При повреждении состояния сохраните его целиком перед восстановлением. Копия до начала миграции не содержит индивидуальных подтверждений и не подходит для обычного отката.

## 4. Допуск к v126 и возврат

Дождитесь `scoped` у каждого активного роутера. Перед v126 приостановите операции изменения флота, сохраните новую проверенную остановочную копию переходного состояния и отдельные архивы Global Logs. v126 сохраняет архивы SQLite для просмотра и скачивания. Новые пакеты не принимаются до возврата на переходный HUB. Записи, которые успеют вытесниться из локального журнала роутера за это окно, доставить после возврата нельзя. Учитывайте окно хранения и подтвердите паузу.

```bash
sudo python3 /opt/router-orchestrator/server-candidates/belt-token-bridge/tools/migrate_belt_agent_tokens.py ready --accept-read-only-logs
```

При отдельном допуске к production используйте процедуру HUB-only для SHA `fb06ee5c8c4bfbec51b159ea948a2472386a2323` и укажите сохранённый локальный ID переходного образа в `BASELINE_TAG`. Сверьте свежие heartbeat, LuCI, SSH, доступность исторических журналов, HOLD и идентичность Xray/nginx. При ошибке запустите переходный образ из `rollback.env` на том же актуальном state. Снова проверьте индивидуальные heartbeat, запрет общего токена у переведённых роутеров и поступление новых журналов. [Процедура v126 HUB-only и откат](https://github.com/indie-master/luci-app-owrt-remote/blob/fb06ee5c8c4bfbec51b159ea948a2472386a2323/docs/BELT-v126-r10-DOCKER.md)
