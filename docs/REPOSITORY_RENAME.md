# Подготовка смены имени репозитория

Цель — `indie-master/router-orchestrator`. Запрос GitHub API к этому имени вернул HTTP 404. Это подтверждает отсутствие видимого репозитория для текущей авторизации. Окончательная доступность проверяется владельцем в Settings перед операцией. ID исходного репозитория — `1410112636`.

| Ссылка | Как переключить |
|---|---|
| README, навигация, галерея, MIT | Относительные ссылки внутри репозитория. Ссылка upstream остаётся прежней. |
| Загрузчик и инструкция GitHub | При переименовании изменить `deploy/router-orchestrator/repository.json` и пример команды в `docs/INSTALLATION.md` для следующих комплектов. |
| Каталог и выпуск | На операторской машине задать `RO_RELEASE_REPOSITORY=indie-master/router-orchestrator`. Actions использует `GITHUB_REPOSITORY`. |
| Проверка CI и provenance | Проверить неизменный ID репозитория, SHA, обязательные jobs, ID артефакта, digest ZIP и Docker image ID. Допустимы только прежнее и новое имя. |
| Тест публичного загрузчика | Синтетическая доставка в `tests/run_belt_mobile_lab.py` допускает оба адреса. |
| Pages | Целевая документация: `https://indie-master.github.io/router-orchestrator/`. Демо: `https://indie-master.github.io/router-orchestrator/demo.html`. Проверить публикацию из `docs/` после разрешения владельца. |
| Рабочие окружения | `git remote set-url origin https://github.com/indie-master/router-orchestrator.git`, затем `git fetch origin` и сверка SHA ветки. |

## Порядок операции

1. Завершить CI и приёмку sequence 11. Зафиксировать ID, SHA веток, работающие URL, настройки Pages, Actions, правила защиты веток и доступ интеграций.
2. В Settings переименовать существующий репозиторий. История, ветки, PR, Issues и лицензия следуют за тем же репозиторием. Проверить ID и ссылки.
3. Проверить HTTPS Git remote, API Actions, загрузку старых ZIP, release tags и assets по прежнему URL с редиректом и по новому URL. Не занимать прежнее имя. GitHub Pages требуют отдельной проверки пути.
4. На синтетической инсталляции проверить старый загрузчик и восстановление из локального подписанного комплекта. Для ранее настроенного агента каталог по-прежнему приходит с URL собственного HUB. У существующего HUB проверить GitHub CLI discovery и получение прежнего релиза через новый remote.
5. Переключить публичные ссылки следующего комплекта. Ранее подписанные байты, Ed25519-ключи, digest и номера последовательностей сохранить. Повторно проверить Privacy Gate, Pages и демо.

При сбое откатить имя в Settings, remote и Pages к ранее сохранённым значениям. Если прежнее имя недоступно, сохранить старые локальные подписанные файлы и вернуться к оформлению только после восстановления доступа к тому же ID.

## Публичное оформление

Описание: Self-hosted OpenWrt fleet management with secure reverse access, signed updates and recovery.

Topics: `openwrt`, `router-management`, `luci`, `docker`, `xray`, `fleet-management`, `self-hosted`.

Social Preview: [PNG 1280 × 640](gallery/social-preview.png).
