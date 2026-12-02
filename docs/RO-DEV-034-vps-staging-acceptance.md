# RO-DEV-034. Чистый standalone на отдельном VPS

Для установки используйте [однострочный установщик](RO-DEV-034-one-line-installer.md). Разделы ниже сохраняют ручную матрицу приёмки и команды для диагностики и восстановления.

Основа разработки `a0532546c1840fcd00b7174b3f6f13728374bab5`, PR #18. Для установки используйте полный SHA из отчёта RO-DEV-034 с результатом CI. Он включает эту инструкцию и исправления первого запуска Owner и VPS Terminal. Команды установки принимают только точный SHA. Виртуальная приёмка RO-DEV-033 пройдена. Матрица ниже предназначена для оператора отдельного VPS и одного чистого OpenWrt с локальным доступом и резервной копией. Production HOLD действует на production.

## 1. Входные данные и read-only preflight

Нужен отдельный Debian 12 или Ubuntu 24.04 amd64 с systemd, работающим rootful Docker и Compose 2.39.4, Python 3, Git, OpenSSL, curl, iproute2, `sshd` и SSH-утилитами. Практический стартовый размер стенда — 2 vCPU, 2 ГиБ RAM и 10 ГиБ свободного диска, плюс запас под снапшот VPS. Сеть должна уже пропускать TCP 80/443 к стенду, а тестовый роутер должен выходить к его HTTPS. Проверьте путь также с устройства Safari. Если сеть, firewall, системный SSH или DNS требуют изменения, остановитесь на preflight.

Подготовьте отдельное DNS-имя панели, семь отдельных SNI для управляемых профилей и доверенные сертификаты для панели и четырёх TLS-профилей. Подходит заранее выпущенная пара с SAN панели и всех TLS-профилей или wildcard подходящего уровня. REALITY использует собственные ключи и согласованную с оператором доступную TLS-цель. Её адрес/порт не ведут обратно на ingress стенда. Используйте IPv4 DNS стенда и существующий сертификат тестовой зоны. Нужны отдельно ревизованный сертификат для ротации и консоль провайдера с возможностью снять и вернуть диск тестового VPS.

В консоли выделенного VPS выполните от root. Все блоки VPS предполагают одну сессию Bash, `set -euo pipefail`, `umask 077`, отключённый `xtrace`. Подставьте адрес и имя своего стенда.

```bash
set -euo pipefail
set +x
umask 077
BASE=/opt/router-orchestrator
LAB=$BASE/ro-dev-034
SRC=$BASE/src
ENV=$LAB/stack.env
PROJECT=ro-dev-034
LAB_HOST=ro34.example.net
LAB_IP=192.0.2.34
SHA=ВСТАВЬТЕ_ПОЛНЫЙ_ПРОВЕРЕННЫЙ_SHA
BRANCH=feature/router-orchestrator-unified-docker-transports-20261123
ADAPTER=router-orchestrator-host-adapter.service
WATCHDOG=router-orchestrator-xray-watchdog.service
TIMER=router-orchestrator-xray-watchdog.timer
export LAB_HOST LAB_IP
[[ $(id -u) == 0 && $(uname -m) == x86_64 ]]
[[ $SHA =~ ^[0-9a-f]{40}$ ]]
hostnamectl
ip -br address
nproc
free -h
df -h /opt /var/lib/docker
date -u
for cmd in git python3 docker openssl curl ss ssh-keygen ssh getent systemctl systemd-analyze; do command -v "$cmd"; done
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH COMPOSE_FILE
[[ $(docker context show) == default ]]
[[ $(docker info --format '{{json .SecurityOptions}}') != *rootless* ]]
[[ $(docker compose version --short | sed 's/^v//') == 2.39.4 ]]
docker --host unix:///var/run/docker.sock info --format '{{.ServerVersion}} {{.SecurityOptions}}'
getent ahostsv4 "$LAB_HOST"
getent ahostsv4 "$LAB_HOST" | awk '{print $1}' | sort -u | grep -Fx "$LAB_IP"
ss -lntup
systemctl list-unit-files 'owrt-remote*' 'router-orchestrator*' 'nginx*' 'xray*'
docker ps -a
[[ ! -e $BASE && ! -L $BASE && ! -e /var/lib/owrt-remote && ! -L /var/lib/owrt-remote ]]
for unit in "$ADAPTER" "$WATCHDOG" "$TIMER" owrt-remote.service; do
  [[ $(systemctl show -p LoadState --value "$unit") == not-found ]]
done
[[ -z $(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT") ]]
[[ -z $(ss -H -ltn '( sport = :80 or sport = :443 or sport = :28088 or sport = :28189 or sport = :28190 or sport = :28444 or sport = :28445 or sport = :29080 or sport = :29022 )') ]]
[[ -z $(getent passwd roterm) ]]
ss -H -ltn 'sport = :22'
```

Сверьте IP и инвентарь с карточкой VPS у провайдера. Требуются пустой проектный каталог, свободные порты и отсутствие чужих контейнеров, Xray, nginx, HUB и его unit-файлов. Проверьте, что все выдаваемые DNS-имена ведут только на стенд. Проверьте, что `sshd` уже принимает локальные ключевые подключения на `127.0.0.1:22`. Если требования не выполняются, используйте другой выделенный VPS. Команда `stack validate` далее запускает временные контейнеры тестирования конфигов.

## 2. Закреплённые исходники, образы и конфигурация

```bash
install -d -m 0700 "$BASE" "$LAB"
chmod 0755 "$BASE"
git clone --single-branch --branch "$BRANCH" https://github.com/indie-master/luci-app-owrt-remote.git "$SRC"
git -C "$SRC" checkout --detach "$SHA"
[[ $(git -C "$SRC" rev-parse HEAD) == "$SHA" ]]
[[ -f $SRC/docs/RO-DEV-034-vps-staging-acceptance.md ]]
[[ -z $(git -C "$SRC" status --porcelain) ]]
printf '%s\n' "$SHA" > "$LAB/staging.sha"
cd "$SRC"
export PYTHONDONTWRITEBYTECODE=1
ro() { python3 "$SRC/docker/manager.py" stack --env-file "$ENV" "$@"; }
XRAY=ghcr.io/xtls/xray-core@sha256:447ffc750a0b87d6e4f2c38425f68105bfc8c789e59c22d83b94eb7e1e648c50
NGINX=nginx@sha256:667473807103639a0aca5b49534a216d2b64f0fb868aaa801f023da0cdd781c7
HUB=router-orchestrator-hub:${SHA:0:12}
for image in "$XRAY" "$NGINX"; do
  docker pull --platform linux/amd64 "$image"
  [[ $(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$image") == linux/amd64 ]]
  docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$image" | grep -Fx "$image"
done
docker run --rm --pull=never --network=none "$XRAY" version | grep '^Xray 26\.10\.21 '
NGX=$(docker run --rm --pull=never --network=none "$NGINX" nginx -V 2>&1)
[[ $NGX == *'nginx/1.29.3'* && $NGX == *'--with-stream_ssl_preread_module'* ]]
STREAM_MODULE=
if [[ $NGX == *'--with-stream=dynamic'* ]]; then
  STREAM_MODULE=/usr/lib/nginx/modules/ngx_stream_module.so
fi
python3 docker/manager.py build
EXPECTED=$(sha256sum vps/owrt-remote-hub.py | awk '{print $1}')
[[ $(docker image inspect -f '{{index .Config.Labels "org.router-orchestrator.hub-source-sha256"}}' "$HUB") == "$EXPECTED" ]]
[[ $(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$HUB") == linux/amd64 ]]
docker image inspect -f '{{.Id}}' "$HUB" "$XRAY" "$NGINX" | tee "$LAB/image-ids.txt"
```

HUB и Verifier используют один локально собранный образ. `image-ids.txt` фиксирует его ID и фактические ID официальных образов на VPS. Базовый Python закреплён digest в Dockerfile. Локальная пересборка может дать новый ID из-за системных пакетов. Для точного отката сохраните эти образы на стенде. Указанные Xray/nginx и Compose взяты из матрицы `docker-stack-integration.yml`.

```bash
install -d -m 0755 "$LAB/xray" "$LAB/assets" "$LAB/tls"
# Пути к заранее подготовленной тестовой TLS-паре.
CERT=/root/ro34-input/fullchain.pem
KEY=/root/ro34-input/privkey.pem
install -o root -g root -m 0644 "$CERT" "$LAB/tls/fullchain.pem"
install -o root -g 23088 -m 0640 "$KEY" "$LAB/tls/privkey.pem"
openssl x509 -in "$LAB/tls/fullchain.pem" -noout -checkhost "$LAB_HOST" -checkend 604800
cd "$LAB"
cat > "$ENV" <<CFG
RO_STACK_NAME=$PROJECT
RO_STACK_MODE=standalone
RO_XRAY_BACKEND=unified_adapter
RO_IMAGE=$HUB
RO_XRAY_IMAGE=$XRAY
RO_NGINX_IMAGE=$NGINX
RO_PUBLIC_URL=https://$LAB_HOST
RO_STATE_DIR=$LAB/state
RO_XRAY_CONFIG_DIR=$LAB/xray
RO_XRAY_ASSET_DIR=$LAB/assets
RO_TLS_DIR=$LAB/tls
RO_NGINX_CONF=$LAB/generated/nginx.conf
RO_NGINX_STREAM_MODULE=$STREAM_MODULE
RO_PORT=28088
RO_HTTP_PORT=80
RO_TLS_PORT=28445
RO_WSS_PORT=28444
RO_WSS_PATH=/ro34-wss/
RO_NGINX_HEALTH_PORT=28189
RO_VERIFIER_PORT=28190
CFG
cat > "$LAB/xray/owrt-remote.json" <<'JSON'
{
  "log": {"loglevel": "warning"},
  "inbounds": [{"listen": "127.0.0.1", "port": 28444, "protocol": "vless",
    "settings": {"clients": [], "decryption": "none"},
    "streamSettings": {"network": "ws", "security": "none", "wsSettings": {"path": "/ro34-wss/"}}}],
  "outbounds": [{"protocol": "blackhole", "tag": "deny"}]
}
JSON
chown root:23088 "$LAB/xray/owrt-remote.json"
chmod 0640 "$LAB/xray/owrt-remote.json"
python3 "$SRC/tools/orchestrator_stack_config.py" --env-file "$ENV" --output-dir "$LAB/generated"
ro validate
```

State создаётся при `start` с UID/GID 23088. Оставьте его пустым до первого запуска. Для дополнительных TLS-профилей положите отдельные заранее проверенные пары в `tls/<слот>/fullchain.pem` и `tls/<слот>/privkey.pem` с теми же правами **до** `validate` и `start`. После старта используйте TLS Manager для операций с управляемыми слотами.

## 3. Запуск и создание Owner

```bash
ro install-host-services
systemctl daemon-reload
systemd-analyze verify "/etc/systemd/system/$ADAPTER" "/etc/systemd/system/$WATCHDOG" "/etc/systemd/system/$TIMER"
ro start
systemctl enable --now "$ADAPTER" "$TIMER"
ro status
systemctl is-active "$ADAPTER" "$TIMER"
curl -fsS --resolve "$LAB_HOST:443:127.0.0.1" "https://$LAB_HOST/health"
curl -sS -w '\n%{http_code}\n' -H 'Content-Type: application/json' --data '{}' \
  --resolve "$LAB_HOST:443:127.0.0.1" "https://$LAB_HOST/api/transport-health/v1/check"
```

Ожидаются четыре `true`, активные adapter и timer, `200` HUB и `403` Verifier без identity. Введите новый пароль дважды через TTY. Команда использует ту же `save_auth`, что и `set-login`, и держит введённый пароль в процессе контейнера.

```bash
docker exec -it "$PROJECT-hub" python -c '
from getpass import getpass
from importlib import import_module
password = getpass("Owner password: ")
if len(password) < 16 or password != getpass("Repeat password: "):
    raise SystemExit("Use at least 16 characters and matching entries")
import_module("owrt-remote-hub").save_auth("stage-owner", password)
print("Owner configured")'
```

Войдите под `stage-owner` по HTTPS. Для RBAC создайте отдельного делегированного Admin через UI и выдайте доступ только к тестовому роутеру. Действия Core Manager, Transport Manager, VPS Terminal и restore проверяйте под Owner.

### VPS Terminal

Один раз создайте отдельного непривилегированного `roterm` на VPS. Используйте действующий `sshd` и проверенный публичный host key VPS. Команды не требуют изменения `sshd_config`. Если текущая политика SSH отклоняет учётную запись или ключ, отметьте Terminal как BLOCKED до подготовки подходящего тестового VPS.

```bash
useradd --create-home --shell /bin/bash roterm
printf 'roterm:%s\n' "$(openssl rand -hex 32)" | chpasswd
install -d -m 0700 "$LAB/terminal"
ssh-keygen -q -t ed25519 -N '' -f "$LAB/terminal/key"
install -d -o roterm -g roterm -m 0700 /home/roterm/.ssh
printf 'from="127.0.0.1",restrict,pty %s\n' "$(cat "$LAB/terminal/key.pub")" \
  > /home/roterm/.ssh/authorized_keys
chown roterm:roterm /home/roterm/.ssh/authorized_keys
chmod 0600 /home/roterm/.ssh/authorized_keys
awk '{print "127.0.0.1", $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub > "$LAB/terminal/known"
```

После каждого запуска или пересоздания контейнера HUB для повторной проверки терминала загрузите ключ и known_hosts в tmpfs HUB. Копии в `/run` доступны UID HUB и исчезают при остановке контейнера. Verifier и архив состояния HUB не получают этот приватный ключ.

```bash
docker exec "$PROJECT-hub" sh -ec 'umask 077; mkdir -p /run/roterm; chmod 700 /run/roterm'
docker exec -i "$PROJECT-hub" sh -ec 'umask 077; cat > /run/roterm/.host-terminal-key' < "$LAB/terminal/key"
docker exec -i "$PROJECT-hub" sh -ec 'umask 077; cat > /run/roterm/.host-terminal-known' < "$LAB/terminal/known"
docker exec "$PROJECT-hub" ssh -i /run/roterm/.host-terminal-key \
  -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=/run/roterm/.host-terminal-known -o GlobalKnownHostsFile=/dev/null \
  roterm@127.0.0.1 id -un
```

## 4. Подключение чистого OpenWrt

Этот пошаговый вариант рассчитан на запасной OpenWrt 24.10+ `x86_64` с LuCI, локальным SSH, свободным overlay для двух бинарников Xray и доступом к консоли. Сохраните локальный `sysupgrade -b` архив до работ, заберите его на станцию оператора. Проверьте `ubus call system board`, `uname -m`, `df -h /overlay /tmp`, `free`, `date -u`, доступность команд `curl wget jq jsonfilter flock ubus sha256sum` и доверенные CA. Установите недостающие зависимости только на тестовое устройство по инструкции его firmware. Для WoL нужен `etherwake` или `wakeonlan` и отдельный тестовый LAN-клиент с включённым WoL. Проверку формата и свободного места дополняет `router_fresh_install.sh --check`.

1. Под Owner зарегистрируйте `ro34-router` через «Добавить роутер». Выберите WSS, порты VPS `29080` (LuCI) и `29022` (SSH), LAN-адреса `127.0.0.1` с портами реальных LuCI и SSH роутера. Сохраните приватно файл `https://<LAB_HOST>/router/ro34-router/config` из авторизованной сессии Owner. Это UCI-настройки с индивидуальными VLESS UUID и bootstrap token. Сверьте ID, HTTPS URL, WSS, `443`, SNI, `/ro34-wss/` и оба обратных тега. Передайте файл на роутер защищённым локальным каналом как `/tmp/ro34-enroll.sh` с правами `0600`.
2. На станции оператора скачайте `Xray-linux-64.zip` и официальный `Xray-linux-64.zip.dgst` из `https://github.com/XTLS/Xray-core/releases/tag/v26.10.21`. Из `.dgst` возьмите ровно SHA256 нужного ZIP и проверьте `sha256sum --check` до распаковки. Сравните с digest выбранного asset GitHub Releases. Извлеките `xray`, вычислите SHA256 бинарника и передайте его локально на роутер как `/tmp/ro34-xray`. Проверьте его повторно по записанному digest. Для другой архитектуры выбирайте отдельный проверенный официальный asset по ABI и не используйте команды x86_64.
3. Выполните локально на тестовом OpenWrt. Подставьте **тот же полный SHA**, что на VPS, и записанный digest бинарника. Команды не включают `wan_direct` и не устанавливают системный Xray.

```sh
set -eu
umask 077
SHA=ВСТАВЬТЕ_ПОЛНЫЙ_ПРОВЕРЕННЫЙ_SHA
BIN_SHA=ВСТАВЬТЕ_SHA256_БИНАРНИКА
cd /tmp
wget -O ro34-fresh.sh "https://raw.githubusercontent.com/indie-master/luci-app-owrt-remote/$SHA/tools/router_fresh_install.sh"
sh ro34-fresh.sh --check "$SHA"
printf '%s  %s\n' "$BIN_SHA" /tmp/ro34-xray | sha256sum -c -
sh ro34-fresh.sh --install "$SHA"
mkdir -p /etc/owrt-remote/xray-boot
chmod 0700 /etc/owrt-remote/xray-boot
PIN=/etc/owrt-remote/xray-boot/xray-$BIN_SHA
cp /tmp/ro34-xray "$PIN"
chmod 0700 "$PIN"
"$PIN" version | grep '^Xray 26\.10\.21 '
uci set "owrtremote.main.xray_bin=$PIN"
uci set owrtremote.main.wan_direct=0
uci commit owrtremote
chmod 0600 /tmp/ro34-enroll.sh
sh -e /tmp/ro34-enroll.sh
chmod 0600 /etc/config/owrtremote
owrt-remote status
owrt-remote heartbeat
```

4. Под Owner выпустите отдельную identity в Transport Manager. Введите её на роутере без эха, затем убедитесь, что подтверждена именно новая identity. Повторите heartbeat, вход в LuCI и вход по SSH через HUB. Локально сохраните безопасную исходную конфигурацию и запишите SHA/версию ядра и модель устройства. Проверка карточки Online дополняет два входа. Удалите временный файл `/tmp/ro34-enroll.sh` после успешного входа.

```sh
stty -echo
IFS= read -r RO34_TOKEN || { stty echo; exit 1; }
stty echo
printf '\n'
printf '%s\n' "$RO34_TOKEN" | owrt-remote transport-bind-identity
unset RO34_TOKEN
owrt-remote heartbeat
```

## 5. Ручная приёмка

На каждой строке запишите PASS, FAIL или BLOCKED, время и наблюдение. Фиксируйте SHA, ID образов, версии firmware/ядра, протокол и профиль. В журнале достаточно маскированных идентификаторов и результата. Перед рискованными пробами держите открытыми консоли VPS и OpenWrt и снимите согласованный снапшот выделенного VPS при остановленном стеке.

| Проверка | Действие и признак PASS |
| --- | --- |
| Safari | Откройте панель в актуальных macOS Safari и iOS Safari. Выполните login/logout, откройте карточку, LuCI, оба терминала и Global Logs. Проверьте ввод, resize и переподключение после закрытия вкладки. Доверенный TLS и отсутствие циклического редиректа. |
| LuCI | Войдите в интерфейс тестового роутера через HUB. Откройте вложенную страницу со статикой и вернитесь к панели. Получите действительную сессию LuCI. |
| SSH | Откройте Router SSH Terminal. Выполните `hostname`, `id` и `exit`. Сверьте имя с локальной консолью роутера. |
| VPS Terminal | Под Owner выполните `hostname`, `id -un` и `exit`. Ожидается имя VPS и `roterm`. Под делегированным Admin доступ закрыт. После перезапуска загрузите ключ в `/run/roterm` повторно. |
| WoL | Усыпите отдельный LAN-клиент, пошлите WoL через тестовый роутер и подтвердите фактическое пробуждение с локальной станции. Для проверки SSH-аутентификации используйте тестовый пароль через форму. |
| Global Logs | Создайте тестовое сообщение через `logger -t owrt-remote 'RO34 acceptance'` на OpenWrt. Проверьте появление, фильтр, загрузку истории и новую запись после перезапуска агента. |
| Core Manager VPS | С рабочими LuCI/SSH выполните restart, upgrade до проверенной 26.10.31 (`ghcr.io/xtls/xray-core@sha256:db94b52238af7311f30044a1ef64e77b0edf285a302c276a7f4d7b368e6a17ab`) и rollback к 26.10.21. Перед запуском сравните digest кандидата в UI с pin. Сверьте итоговый ID Xray, статус задания, heartbeat и оба входа после каждой операции. |
| Core Manager OpenWrt | Выберите один тестовый роутер, проверьте инвентарь и подготовку официального кандидата для его ABI. Активируйте проверенную версию и выполните обратный переход на 26.10.21 через поддерживаемый downgrade/rollback. Для каждого перехода проверьте фактический PID/версию, heartbeat, LuCI и SSH. |
| Семь транспортов | Для каждого из WSS/TLS, TCP/TLS, REALITY TCP, XHTTP/TLS, XHTTP/REALITY, gRPC/TLS и gRPC/REALITY создайте профиль с отдельным SNI и публичным портом 443. В Transport Manager проведите validate, stage, подтверждение digest и публикацию. Назначьте профиль, выполните agent Stage → Probe → Activate. Проверьте heartbeat и два аутентифицированных входа. Верните рабочий enrollment либо исходный профиль и снова подтвердите каналы. Запишите семь отдельных результатов. Нужны различные SNI и свободные loopback-порты для backend Xray. |
| HOLD и fallback | Проведите сценарий ниже. Убедитесь по истории и обоим входам, что агент выбрал проверенный резерв, а HUB принял тот же профиль после возвращения. |
| TLS | Проверьте цепочку и SAN панели из Safari и с роутера. Для TLS-профиля импортируйте вторую тестовую пару, сверьте digest, выполните ротацию, повторите входы и верните прежнюю пару штатным rollback. Тест выдачи DNS-01 возможен с отдельно предоставленными тестовыми DNS credentials и текущим управляемым механизмом TLS. |
| Reboot | Выполните по очереди отдельные перезагрузки OpenWrt и VPS с доступной консолью. После каждой подтвердите новый boot ID, работающие сервисы, сохранённый профиль и версию Xray, свежий heartbeat, LuCI и SSH. После VPS reboot проверьте автозапуск adapter/timer и повторно загрузите ключ терминала. |
| Backup/restore | Выполните раздел 6. Зафиксируйте SHA256 архива, время восстановления, проверку SQLite/каталога и входы в восстановленный стенд. |

### Управляемый отказ основного транспорта

Назначьте два опубликованных профиля, например WSS/TLS и TCP/TLS. Активируйте назначенный WSS/TLS через UI, подтвердите оба входа, включите fallback и дождитесь heartbeat с применённой политикой и файла `/etc/router-orchestrator/transport/assignments.snapshot`. Перед пробой подтвердите работу резерва отдельной операцией Probe и завершите ручное задание. На выделенном VPS `docker stop "$PROJECT-hub"` оставляет Xray/nginx/Verifier работающими. По HTTPS `/health` ожидается `502`, а POST `{}` к `/api/transport-health/v1/check` возвращает `403`.

На роутере локально сохраните `/etc/router-orchestrator/transport/active.json`. Порт `1` ниже должен быть недоступен на отдельном тестовом VPS. Эта инъекция меняет порт в двух outbounds собственного профиля Router Orchestrator. Она сохраняет ссылку назначения, кеш резерва и остальные OpenWrt-сервисы.

```sh
set -eu
umask 077
T=/etc/router-orchestrator/transport
cp "$T/active.json" /tmp/ro34-active-good.json
jq -e '.remarks | startswith("ro-profile:")' "$T/active.json" >/dev/null
jq '(.outbounds[] | select(.protocol == "vless") | .settings.port) = 1' \
  /tmp/ro34-active-good.json > "$T/.ro34-fault.json"
mv "$T/.ro34-fault.json" "$T/active.json"
/etc/init.d/owrt-remote restart
```

Наблюдайте за сменой профиля в `active.json`, локальной историей и обоими loopback-портами резерва на VPS. LuCI можно запросить локально с VPS через выделенный порт, а SSH проверять по баннеру. Порты возьмите из SQLite запросом только для чтения. После `docker start "$PROJECT-hub"` дождитесь свежего heartbeat, выполните два аутентифицированных входа, проверьте историю и `active_profile` в интерфейсе. Если тест прерван, восстановите основной профиль через штатную активацию при доступном HUB. При недоступном HUB верните сохранённый `active.json` только после завершения или отката испытания и при остановленном тестовом агенте. Для повторной пробы с активным HOLD создайте `.xray-maintenance-hold` исключительно в `$LAB/state` перед инъекцией. Подтвердите сохранение исходного профиля и снимите этот тестовый HOLD после восстановления конфига. При отдельной пробе недоступности Verifier остановите его контейнер, восстановите рабочий исходный конфиг и подтвердите локальный запуск Xray. Затем верните Verifier. Перед повтором дождитесь cooldown и очистки незавершённых заданий.

## 6. Резервная копия, откат и удаление

Остановите TCP/SSH-сеансы и завершите испытания/транзакции. `stack backup` требует остановленный стек. Архив содержит SQLite, конфиги, TLS и credentials. Храните его в закрытом каталоге, при выносе шифруйте отдельно.

```bash
systemctl stop "$TIMER" "$WATCHDOG" "$ADAPTER"
ro stop
ro backup
ARCHIVE=$(find "$LAB/backups" -maxdepth 1 -type f -name 'router-orchestrator-*.tar.gz' -printf '%T@ %p\n' | sort -nr | sed -n '1s/^[^ ]* //p')
[[ -f $ARCHIVE ]]
sha256sum "$ARCHIVE"
RESTORE=$LAB/restore-$(date -u +%Y%m%dT%H%M%SZ)
python3 "$SRC/docker/manager.py" restore "$ARCHIVE" --stack-bundle --destination "$RESTORE"
# В том же окне остановки используйте восстановленную SQLite и состояние
# при исходных журналах, конфигурации Xray/nginx и ID образов.
cmp "$RESTORE/private/stack.env" "$ENV"
cmp "$RESTORE/private/xray-active.json" "$LAB/xray/owrt-remote.json"
cmp "$RESTORE/private/nginx-active.conf" "$LAB/generated/nginx.conf"
[[ ! -e $RESTORE/state-before ]]
mv -T -- "$LAB/state" "$RESTORE/state-before"
mv -T -- "$RESTORE/state" "$LAB/state"
ro start
systemctl start "$ADAPTER" "$TIMER"
ro status
```

Изолированный restore проверяет архив и SQLite/каталог и создаёт `state` и `private`. Команды выше проверяют восстановление HUB из архива при том же релизе, конфигурации и каталоге транспортов. Если запуск не проходит, остановите стенд, переместите восстановленный `$LAB/state` в `$RESTORE/state-failed` и верните `$RESTORE/state-before` на исходный путь через `mv -T`. Для проверки полного восстановления вместе с правами монтирования, образами и systemd используйте обратимый снапшот **этого выделенного VPS** с исходными путями, systemd и ID образов. Сделайте контрольный снапшот текущего состояния, затем через консоль провайдера верните заранее снятый снапшот остановленного стенда, запустите стек и проверьте SHA, порты, сертификаты, админа, heartbeat, LuCI и SSH. Сохраните архив вне возвращаемого диска. `stack recover` предназначен для журнала незавершённой операции. `stack rollback` применим после совместимого `stack update` с зафиксированной предыдущей ревизией. На первой установке откат выполняется остановкой стенда или возвратом чистого снапшота VPS.

Демонтаж выполняйте из локальной консоли после проверки имени/IP, SHA и `managed-stack.conf`. Сначала отключите тестовый агент. Для возврата чистого устройства используйте проверенный локальный backup OpenWrt. `uninstall.sh` из этого SHA удаляет агентские файлы, а `PURGE=1` также удаляет UCI и web key. Дополнительные каталоги клиента (`/etc/router-orchestrator/transport` и закреплённый бинарник `/etc/owrt-remote/xray-boot/xray-<SHA256>`) удаляйте после проверки, что их создал этот стенд. При проверке удаления оценивайте состояние и после reboot.

На VPS при отсутствии незавершённой операции остановите стек штатно и удалите только его остановленные контейнеры, предварительно сверив все четыре имени, проект и mounts через `docker inspect`. Если журнал pending, сначала `ro recover` или возврат снапшота. Для удаления systemd файлов используйте следующие проверки.

```bash
[[ $LAB == /opt/router-orchestrator/ro-dev-034 && $PROJECT == ro-dev-034 ]]
[[ $(cat "$LAB/staging.sha") == "$SHA" ]]
grep -Fx "RO_MANAGED_STACK_ENV=$ENV" "$BASE/managed-stack.conf"
systemctl disable --now "$TIMER" "$ADAPTER"
systemctl stop "$WATCHDOG"
ro stop
for service in hub xray nginx verifier; do
  name="$PROJECT-$service"
  [[ $(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$name") == "$PROJECT" ]]
  [[ $(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$name") == "$service" ]]
  [[ $(docker inspect -f '{{.State.Status}}' "$name") == exited ]]
done
docker rm "$PROJECT-hub" "$PROJECT-xray" "$PROJECT-nginx" "$PROJECT-verifier"
rm -- "/etc/systemd/system/$ADAPTER" "/etc/systemd/system/$WATCHDOG" \
  "/etc/systemd/system/$TIMER" "$BASE/managed-stack.conf"
systemctl daemon-reload
if [[ -f $LAB/terminal/key.pub ]] && getent passwd roterm >/dev/null; then
  [[ $(getent passwd roterm | cut -d: -f6) == /home/roterm ]]
  grep -Fx "from=\"127.0.0.1\",restrict,pty $(cat "$LAB/terminal/key.pub")" \
    /home/roterm/.ssh/authorized_keys
  userdel -r roterm
fi
mv -- "$LAB" "$BASE/retired-ro-dev-034-$(date -u +%Y%m%dT%H%M%SZ)"
```

Сохраните архивы и сверенный набор образов до завершения приёмки. Полное удаление данных выполняйте через возврат чистого снапшота или удаление **выделенного тестового VPS** после сохранения результатов. Глобальный prune и очистка системных сетевых правил для этого сценария не требуются.
