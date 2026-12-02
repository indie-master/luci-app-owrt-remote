# Однострочная установка Router Orchestrator

Выполняйте на согласованном staging VPS Debian 12 или Ubuntu 24.04 amd64. Возьмите полный SHA с успешным CI из отчёта PR #18. Установщик скачивает файл и Git-объекты по этому SHA, сверяет checkout и использует закреплённые версии Xray 26.10.21 и nginx 1.29.3. Production HOLD применяется до старта и при изменениях.

## Интерактивный запуск

Подставьте проверенный SHA в последний аргумент. Остальные параметры запросит мастер.

```sh
sudo sh -ec 't=$(mktemp); trap "rm -f -- \"$t\"" EXIT; curl --proto "=https" -fsSL "https://raw.githubusercontent.com/indie-master/luci-app-owrt-remote/$1/docker/install.sh" -o "$t"; sh "$t" --unified "$@"' sh ПРОВЕРЕННЫЙ_SHA
```

Для `master-agent` выберите `external-stream`. Подготовьте отдельное DNS-имя панели с A-записью `46.37.123.18`. Для проверки DNS добавьте к команде `--public-ip 46.37.123.18`. Укажите отдельный полный PEM chain и закрытый ключ или email и root-private файл токена Cloudflare для DNS-01 ACME. Закрытый ключ и файл токена должны быть доступны только root. Установщик использует локальный rootful Docker, Compose 2.39+ и существующий sshd на `127.0.0.1:22`. Он проверяет CPU, RAM, свободное место, единицы systemd, имена контейнеров, доступность портов и наличие предыдущей установки.

В `external-stream` порт TCP 443 принадлежит одному stream-серверу nginx с `ssl_preread`, SNI map и `reuseport`. Внутренний nginx, HUB, Verifier и Xray используют loopback. Установщик проверяет конфигурацию во временном mount namespace, затем просит подтвердить reload. Для перехода с HTTPS listener nginx на stream запрашивается отдельное предварительное согласие. В поддерживаемой схеме прежние HTTPS vhosts переезжают на общий loopback-порт, исходный адрес клиента передаётся по PROXY protocol, прежние сертификаты сохраняются. После reload сравниваются TLS-сертификаты и HTTP-статусы прежних vhosts и проверяются HUB, Verifier и WebSocket панели. При ошибке исходные файлы и маршруты восстанавливаются.

| Режим | Публичный вход |
| --- | --- |
| `external-stream` | Внешний nginx stream TCP 443, внутренний nginx завершает TLS панели и WSS |
| `external-only` | Внешний nginx завершает TLS панели и WSS. Для выделенных SNI используется его stream TCP 443 |
| `standalone` | Docker nginx владеет TCP 443 и TCP 80 для перенаправления на HTTPS |

Укажите каждому дополнительному TLS/REALITY-профилю отдельное имя в запросе мастера или повторите `--transport-route sni.example.org[:PORT]`. Для профиля в Transport Manager используйте указанный установщиком loopback-порт и публичный TCP 443. Для проверки прежнего приложения на стабильном endpoint повторите `--legacy-probe host.example.org/health`. Для существующего TCP/TLS назначения без HTTP используйте `--legacy-tls-probe host.example.org`. Многослойные, нестандартные и неоднозначные конфигурации nginx требуют отдельного согласованного плана.

## Неинтерактивный запуск и обслуживание

В ту же команду после SHA добавьте аргументы. Для read-only preflight достаточно `--preflight --non-interactive --mode external-stream --host PANEL --public-ip 46.37.123.18`.

Для установки добавьте `--non-interactive --mode external-stream --host PANEL --public-ip 46.37.123.18 --cert /root/staging/fullchain.pem --key /root/staging/privkey.pem --owner stage-owner --owner-password-file /root/staging/owner-password --approve-nginx-reload`. Используйте пароль не короче 16 символов. Для ACME вместо PEM-пары укажите `--acme-email EMAIL --acme-credentials /root/staging/cloudflare.ini`. Добавляйте `--approve-http-migration` после проверки плана preflight, если обнаружен HTTP listener на 443. Внешний nginx и его общие сертификаты остаются под управлением владельца VPS.

- Повторите команду с исходным SHA, чтобы проверить готовность или продолжить прерванную установку. Для незавершённой установки повторите её параметры и подтверждения.
- Используйте `--action update --approve-update` с новым проверенным SHA для совместимого обновления HUB. Существующий lifecycle сохраняет backup и rollback-образ. `--action rollback` возвращает предыдущую ревизию, когда проверка схемы SQLite это допускает.
- Используйте `--action uninstall --approve-remove --approve-nginx-reload` для удаления созданных маршрутов nginx, контейнеров, units и учётной записи VPS Terminal. Копии state и backup сохраняются в приватном каталоге `/opt/router-orchestrator/installation`. Удаление блокируется, если обнаружены поздние изменения в управляемых файлах nginx.
- VPS Terminal использует отдельную непривилегированную учётную запись `roterm` и ключ с ограничением на localhost. Системный SSH остаётся под действующей политикой VPS. После рестарта HUB systemd восстанавливает ключ в tmpfs HUB.

Когда установщик выведет URL, войдите под Owner и добавьте чистый OpenWrt. Используйте команды подключения из панели и [матрицу ручной приёмки](RO-DEV-034-vps-staging-acceptance.md) для Safari, LuCI, SSH, VPS Terminal, WoL, Global Logs, Core Manager, транспортов, fallback, TLS, reboot и backup/restore.
