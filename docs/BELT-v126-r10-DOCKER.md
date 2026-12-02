# OWRT Hub v126-r10 в Docker для Belt

Исходник upstream `kzolotarev95/luci-app-owrt-remote`, тег `v126-r10`, commit `017c16cbe85d07393d9af88e389d2ed9dd70e41d`. Контрольная точка Docker Belt — `7ff2cf43e2b400f1858d33a497110e2e161b4294`, образ `router-orchestrator-hub:unified-7ff2cf43e2b4`. Проверки кандидата используют изолированный синтетический state на основе исходника Belt. Развёртывание требует отдельного согласования.

## Барьеры перед обновлением

| Область | Условие допуска |
| --- | --- |
| Heartbeat | Исходник Belt принимает общий `agent.token`. v126 принимает индивидуальный HMAC-токен из `agent-credentials-v2.key`, ID и текущего VLESS UUID. Агенты с прежним токеном получат HTTP 401 при замене одного образа. |
| Откат авторизации агента | `7ff2cf43` принимает только прежний общий токен. Подготовьте отдельно согласованный промежуточный образ на основе Belt, который умеет принимать индивидуальные токены параллельно с действующим общим токеном. Согласуйте поочерёдную замену только `hub_token` на действующих агентах. Проверьте свежий heartbeat каждого агента с его индивидуальным токеном и готовность промежуточного образа к откату. При отсутствии этих доказательств остановитесь после сборки и изолированной репетиции. |
| WSS и TCP | Действующие каналы продолжают работать через запущенные Xray и nginx. Кандидат сверяет UUID, reverse-теги и loopback-порты через `xray.current`. Запись CFG текущего Belt остаётся отдельной операцией. Для нового TLS-роутера сначала отдельно согласуйте и проверьте listener v126 и поддержку его применения Host Adapter. |
| Global Logs | В Docker таблица `router_logs` сохраняется. Архив доступен для чтения и скачивания с прежним разрешением G. Приём новых пакетов журнала и очистка отсутствуют в кандидате. Агентские установщики v126 удаляют прежние локальные архивы, поэтому обновление агента из этого Docker HUB заблокировано до отдельного решения по их сохранению. |
| VPS Terminal | Действующий `roterm@127.0.0.1`, существующая SSH-пара, закреплённый host key и парольный sudo. Проверьте вход Owner, отказ для делегированного пользователя и запрос пароля в отдельном сеансе. Системный SSH и sudoers остаются у оператора. |

Утвердите базовый список действующих роутеров. Для каждого запишите отдельно свежесть heartbeat, ответ LuCI и рабочий вход SSH. Сопоставьте ожидаемые деградировавшие каналы с наблюдениями до и после. Сохраните существующий HOLD. Источник проверки индивидуальных токенов должен подтверждать реальный запрос каждого агента. Генерация токена на сервере сама по себе этого не доказывает.

## Сборка и репетиция

В root-сессии оператора выберите полный SHA кандидата с успешным workflow `v126-r10 Belt Docker HUB`. В защищённом отдельном checkout закрепите этот SHA, затем соберите только HUB.

```bash
set -euo pipefail
umask 077
ROOT=/opt/router-orchestrator
SRC="$ROOT/server-candidates/v126-r10"
COMMIT=ПОЛНЫЙ_ПРОВЕРЕННЫЙ_SHA
[[ $COMMIT =~ ^[a-f0-9]{40}$ ]]
git clone --no-checkout https://github.com/indie-master/luci-app-owrt-remote.git "$SRC"
git -C "$SRC" checkout --detach "$COMMIT"
[[ $(git -C "$SRC" rev-parse HEAD) == "$COMMIT" ]]
[[ -z $(git -C "$SRC" status --porcelain) ]]
SOURCE_HASH=$(sha256sum "$SRC/vps/owrt-remote-hub.py" | cut -d' ' -f1)
TAG=router-orchestrator-hub:v126-r10-${COMMIT:0:12}
docker build --platform linux/amd64 -f "$SRC/docker/hub/Dockerfile" \
  --build-arg HUB_SOURCE_SHA256="$SOURCE_HASH" --build-arg HUB_GIT_SHA="$COMMIT" -t "$TAG" "$SRC"
NEXT=$(docker image inspect -f '{{.Id}}' "$TAG")
[[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$NEXT") == "$COMMIT" ]]
[[ $(docker image inspect -f '{{index .Config.Labels "org.router-orchestrator.hub-source-sha256"}}' "$NEXT") == "$SOURCE_HASH" ]]
```

Воспроизведите CI на изолированном стенде с отдельной копией состояния Belt. Копию работающей SQLite получайте Backup API. Для окончательной консистентной копии всего state остановите единственного писателя в согласованное окно. Храните реальные состояния, пароли, UUID и токены в закрытом каталоге оператора. Workflow репетирует исходный Belt и v126-r10 с настоящими WSS/TCP reverse, синтетическими LuCI/SSH, восстановлением архива и запуском прежнего HUB на последних данных.

## Последующее обновление одного HUB

Выполняйте этот раздел только после допуска из таблицы, успешной репетиции на закрытой копии Belt и отдельного разрешения на production. Сначала согласуйте окно и исключите параллельные работы с HUB, Xray и nginx. Работайте через отдельную SSH или rescue-консоль.

```bash
unset RO_HUB_IMAGE COMPOSE_FILE COMPOSE_PROJECT_NAME
OLD=$(docker inspect -f '{{.Image}}' router-orchestrator-hub)
BASELINE_TAG=ПРОВЕРЕННЫЙ_ПРОМЕЖУТОЧНЫЙ_ОБРАЗ
[[ $BASELINE_TAG != router-orchestrator-hub:unified-7ff2cf43e2b4 ]]
[[ $(docker inspect -f '{{.Config.Image}}' router-orchestrator-hub) == "$BASELINE_TAG" ]]
STATE=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/owrt-remote"}}{{.Source}}{{end}}{{end}}' router-orchestrator-hub)
[[ $STATE == "$ROOT/data" && -d $STATE && ! -L $STATE ]]
[[ -f $STATE/.xray-maintenance-hold && ! -L $STATE/.xray-maintenance-hold ]]
[[ -S /run/router-orchestrator/control.sock ]]
CHECKPOINT=$(mktemp -d "$ROOT/v126-checkpoint.XXXXXXXX")
install -m 0600 "$ROOT/.env" "$CHECKPOINT/previous.env"
sha256sum "$STATE/.xray-maintenance-hold" /etc/xray/owrt-remote.json \
  "$ROOT/docker-compose.yml" > "$CHECKPOINT/invariants.sha256"
docker inspect -f '{{.Id}} {{.Image}} {{.State.Pid}}' router-orchestrator-xray router-orchestrator-nginx \
  > "$CHECKPOINT/peers"
printf '%s\n' "$OLD" "$NEXT" > "$CHECKPOINT/images"
docker image save -o "$CHECKPOINT/previous-image.tar" "$OLD"
python3 - "$CHECKPOINT" "$NEXT" "$OLD" <<'PY'
from pathlib import Path
import re, sys
root, candidate, rollback = Path(sys.argv[1]), *sys.argv[2:]
old = (root / "previous.env").read_text()
for name, image in (("candidate", candidate), ("rollback", rollback)):
    assert re.fullmatch(r"sha256:[a-f0-9]{64}", image)
    new, count = re.subn(r"(?m)^RO_HUB_IMAGE=.*$", f"RO_HUB_IMAGE={image}", old)
    assert count == 1
    (root / (name + ".env")).write_text(new)
PY
compose_at() {
  local settings=$1
  shift
  docker compose --project-directory "$ROOT" -f "$ROOT/docker-compose.yml" --env-file "$settings" "$@"
}
compose_at "$CHECKPOINT/previous.env" config --format json > "$CHECKPOINT/previous-model.json"
compose_at "$CHECKPOINT/candidate.env" config --format json > "$CHECKPOINT/candidate-model.json"
python3 - "$CHECKPOINT" "$NEXT" <<'PY'
from pathlib import Path
import json, sys
root = Path(sys.argv[1])
old, new = (json.loads((root / (name + "-model.json")).read_text()) for name in ("previous", "candidate"))
assert new["services"]["hub"]["image"] == sys.argv[2]
old["services"]["hub"]["image"] = sys.argv[2]
assert old == new, "Compose must change only the HUB image"
PY
```

Остановите только HUB. Создайте backup и проверьте извлечение и целостность SQLite до запуска кандидата. При ошибке верните согласованный образ отката на исходном state из той же консоли.

```bash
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
sha256sum "$CHECKPOINT/state.tar" "$CHECKPOINT/previous-image.tar" > "$CHECKPOINT/archives.sha256"
compose_at "$CHECKPOINT/candidate.env" up -d --no-deps --no-build --pull never --force-recreate hub
[[ $(docker inspect -f '{{.Image}}' router-orchestrator-hub) == "$NEXT" ]]
curl -fsS --retry 20 --retry-connrefused 'http://127.0.0.1:8088/health?panel-update=1' |
  python3 -c 'import json,sys; p=json.load(sys.stdin); assert p["ok"] and p["revision"]==sys.argv[1]' "$SOURCE_HASH"
sha256sum -c "$CHECKPOINT/invariants.sha256"
docker inspect -f '{{.Id}} {{.Image}} {{.State.Pid}}' router-orchestrator-xray router-orchestrator-nginx | diff - "$CHECKPOINT/peers"
```

Подтвердите вход Owner в Safari, делегированный доступ, Global Logs, File Manager, heartbeat, LuCI, SSH и WoL по базовой матрице. Проверьте VPS Terminal и парольный sudo. Только после приёмки закрепите выбранный образ:

```bash
commit_env() {
  local settings=$1 pending
  pending=$(mktemp "$ROOT/.env.v126.XXXXXXXX")
  install -m 0600 "$settings" "$pending"
  mv -T -- "$pending" "$ROOT/.env"
  sync -f "$ROOT"
}
cmp -s "$ROOT/.env" "$CHECKPOINT/previous.env"
commit_env "$CHECKPOINT/candidate.env"
```

Через терминал панели доступны команды статуса и логов контейнера. Кнопка установки подписанного bare-metal HUB возвращает понятный отказ в Docker.

## Откат

Файл `rollback.env` закрепляет локальный ID согласованного промежуточного образа с проверенной поддержкой токенов текущих агентов. Доказательство запуска исходного `7ff2cf43` на SQLite v126 распространяется только на стенд, где прежние токены сохранены.

1. Сверьте инварианты, остановите только текущий HUB и убедитесь, что другого писателя нет.
2. Запустите предыдущий образ командой `compose_at "$CHECKPOINT/rollback.env" up -d --no-deps --no-build --pull never --force-recreate hub`. Сохраните актуальный state, включая историю и сессии, которые появились после старта v126.
3. Проверьте прежнюю ревизию health, исходный список heartbeat, LuCI, SSH и байты журналов. Сверьте Xray/nginx и HOLD. Если активный `.env` совпадает с `candidate.env` или `previous.env`, выполните `commit_env "$CHECKPOINT/rollback.env"`.
4. При повреждении данных сохраните весь актуальный state отдельно и проверьте контрольные суммы checkpoint. Восстанавливайте из проверенной копии под отдельным решением оператора и только при остановленном HUB.

## Следующая синхронизация

1. Разрешите новый upstream-тег до точного commit. Изучите release notes, bootstrap и все SQL-миграции с удалением или переписыванием данных.
2. Создайте отдельный worktree от этого тега. Перенесите точечные Docker-коммиты после проверки diff, особенно обработку токенов, архивы, SSH и socket-протокол.
3. Проверьте подписанные upstream-компоненты и встроенные bundles. Соберите образ с Git SHA и SHA256 исходника. Запустите регрессии изолированно на копии состояния предыдущей версии.
4. Опубликуйте проверенный кандидат в отдельной рабочей ветке. Обновляйте операционные инструкции по наблюдаемому формату SQLite и фактическим результатам. Физическую приёмку и production-решение оформляйте отдельно.
