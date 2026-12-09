<p align="center"><img src="docs/gallery/social-preview.png" alt="Router Orchestrator · Self-hosted OpenWrt Management Platform" width="100%"></p>

# Router Orchestrator

Управление парком OpenWrt через Docker HUB и исходящие соединения. Открывайте LuCI и SSH удалённых устройств через обратные каналы, следите за heartbeat и журналами, устанавливайте подписанные обновления с откатом.

[Быстрый старт](#быстрый-старт) · [Документация](docs/index.html) · [Демонстрация](docs/demo.html) · [Скриншоты](docs/index.html#gallery) · [Модель доверия](docs/TRUST.md)

Кандидат **sequence 11** · продукт **0.1.0-preview.6** · агент **0.1.3** · upstream **v126-r10** · [CI](https://github.com/indie-master/luci-app-owrt-remote/actions/workflows/belt-docker-hub.yml) · [MIT](LICENSE)

## Архитектура

```text
Оператор → HTTPS → Docker HUB → обратные каналы → LuCI и SSH
                         ↑                             │
                         └──── исходящий Xray с OpenWrt ┘
```

HUB управляет карточками устройств, приглашениями и Fleet Updater. Агент OpenWrt отправляет heartbeat, обслуживает туннели Xray и показывает локальное состояние в LuCI и CLI. Используются Python, Docker Compose, Xray, BusyBox и UCI.

| Компонент | Проверяемая платформа |
|---|---|
| Docker HUB | Linux amd64 и arm64 |
| Агент | OpenWrt 23.05 и 24.10, aarch64_cortex-a53 и mipsel_24kc |
| Новые подключения | WSS/TLS |

## Быстрый старт

1. **VPS.** Подготовьте HTTPS, серверный Xray, Host Adapter и Compose. Проверьте происхождение и подпись комплекта, затем запустите HUB. [Установка и откат HUB](docs/INSTALLATION.md#чистый-сервер)
2. **OpenWrt.** Откройте мастер HUB, создайте карточку и получите команду с приглашением. Выполните её из локального SSH-сеанса с проверенным host key. [Сценарии подключения](docs/index.html#agent)

На роутере доступны `ro status`, `ro doctor`, `ro logs`, `ro connect`, `ro update`, `ro start`, `ro stop`, `ro restart` и `ro help`. [Справочник](docs/index.html#cli)

## Безопасность

Используются индивидуальные токены, одноразовые приглашения, закреплённые ключи, проверка SHA256 и Ed25519, контроль последовательности релизов и транзакционные обновления. Изменения серверного Xray требуют разрешения оператора. [Модель доверия](docs/TRUST.md)

Основа приложения — [luci-app-owrt-remote v126-r10](https://github.com/kzolotarev95/luci-app-owrt-remote). Лицензия и атрибуция исходных компонентов приведены в [LICENSE](LICENSE).
