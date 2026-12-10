<p align="center"><img src="docs/gallery/social-preview.png" alt="Router Orchestrator — Self-hosted OpenWrt Management Platform" width="100%"></p>

# Router Orchestrator

Самостоятельная платформа управления парком OpenWrt. HUB работает на Linux, агенты устанавливают исходящие защищённые соединения. Удалённый LuCI и SSH доступны через обратные каналы без проброса входящих портов на роутере.

[Быстрый старт](#быстрый-старт) · [Инструкция](docs/index.html) · [Демо](docs/demo.html) · [Скриншоты](#интерфейсы) · [CLI](#cli) · [Безопасность](#безопасность)

**0.1.0-preview.6** · агент **0.1.3** · sequence **11** · [CI](https://github.com/indie-master/luci-app-owrt-remote/actions/runs/48327398955) · [MIT](LICENSE)

> Предварительная версия. Публичный подписанный дистрибутив и GitHub Pages ещё не опубликованы. HTML-документацию и офлайн-демо можно открыть из локальной копии репозитория.

## Возможности

| HUB | Агент OpenWrt |
| --- | --- |
| Карточки устройств, ресурсы и heartbeat | Исходящие подключения Xray |
| Обратные каналы LuCI и SSH | Локальные LuCI и панель управления |
| Мастер подключения и индивидуальные токены | Проверка подписи, архитектуры и ресурсов |
| Fleet Updater и контроль результата | Транзакционное обновление и откат |
| Global Logs | CLI для диагностики и управления |

## Архитектура

```mermaid
flowchart LR
  A[Оператор] -->|HTTPS| H[Docker HUB]
  H -->|Reverse LuCI / SSH| X[Xray на сервере]
  R[OpenWrt · агент] -->|Исходящий WSS/TLS| X
  R -->|Heartbeat и журналы| H
  H -->|Подписанный каталог| R
```

HUB использует ограниченный Host Adapter для разрешённых операций с серверным Xray. Службы роутера не требуют публичного входящего SSH или LuCI.

| Компонент | Проверенная матрица |
| --- | --- |
| Docker HUB | Linux amd64 и arm64 |
| Хосты CI | Ubuntu 20.04 / 22.04 / 24.04 / 26.04 |
| Агент | OpenWrt 23.05 / 24.10 |
| ABI | aarch64_cortex-a53 / mipsel_24kc |
| Новые подключения | WSS/TLS |

## Быстрый старт

**1. HUB на VPS.** Подготовьте HTTPS, серверный Xray, Host Adapter и Compose. Проверьте происхождение CI-комплекта и подпишите его ключом своей установки. [Пошаговое развёртывание и обновление](docs/index.html#hub).

**2. Агент OpenWrt.** В мастере HUB создайте карточку, согласуйте серверный профиль и получите команду с приглашением. Выполните её в локальном SSH-сеансе с проверенным host key. [Сценарии установки](docs/index.html#agent).

**3. Проверка.** Убедитесь, что heartbeat, LuCI, SSH и журналы подтверждены. Для диагностики используйте `ro doctor`. [Обновление и восстановление](docs/index.html#updates).

## Интерфейсы

Снимки испытательного стенда с синтетическими данными. Нажмите на изображение для просмотра.

| HUB | Панель агента |
| --- | --- |
| [![Дашборд HUB](docs/gallery/dashboard-default-1440.png)](docs/gallery/dashboard-default-1440.png) | [![Панель агента](docs/gallery/cgi-after-1440.png)](docs/gallery/cgi-after-1440.png) |
| [![Мастер установки](docs/gallery/wizard-default-1440.png)](docs/gallery/wizard-default-1440.png) | [![Нативный LuCI](docs/gallery/luci-native-after-1440.png)](docs/gallery/luci-native-after-1440.png) |

[Мобильные интерфейсы и остальные снимки](docs/index.html#gallery) · [Офлайн-демо с интерактивными сценариями](docs/demo.html)

## CLI

```sh
ro status
ro doctor
ro logs
ro help
```

Также доступны `ro connect`, `ro update`, `ro start`, `ro stop`, `ro restart`. Управляющие команды могут прервать удалённое соединение. Без аргументов `ro update` проверяет каталог. [Справочник](docs/index.html#cli).

## Безопасность

Индивидуальные токены, одноразовые приглашения, закреплённые ключи, Ed25519, SHA256, защита от downgrade и транзакционные обновления. Изменения серверного Xray требуют разрешения оператора. [Модель доверия](docs/TRUST.md).

Технологии: Python, Docker Compose, Xray, BusyBox, UCI, LuCI.

Основа приложения — [luci-app-owrt-remote v126-r10](https://github.com/kzolotarev95/luci-app-owrt-remote). Исходная атрибуция и [лицензия MIT](LICENSE) сохраняются.
