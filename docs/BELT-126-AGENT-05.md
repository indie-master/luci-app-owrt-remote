# Belt 5 · Установка роутера

Исходный HUB и принятый агент — Belt 4, коммит `5b3aff578c83d4965a26f05da8dde3ab766f0fca`. Кандидат использует upstream v126-r10. Для мастера нужен HUB из этого кандидата и подписанный каталог sequence 5.

## Подготовка HUB

Из чистого checkout итогового SHA установите переменные REV, RUN, ID по отчёту GitHub Actions. CI_ZIP указывает на оригинальный ZIP amd64. VERIFIED и SIGNED_RELEASE — новые каталоги. Проверяющая машина использует учётные данные GitHub с доступом на чтение артефактов. Закрытый ключ нужен только владельцу на отдельной подписывающей машине.

```sh
python3 scripts/belt-release.py verify-candidate --run "$RUN" --revision "$REV" --artifact-id "$ID" --ci-zip "$CI_ZIP" --output "$VERIFIED"
python3 scripts/belt-release.py sign --run "$RUN" --revision "$REV" --artifact-id "$ID" --ci-zip "$CI_ZIP" --key "$BELT_SIGNING_KEY" --output "$SIGNED_RELEASE"
```

По разрешению владельца проверьте реестр и текущий SHA, сделайте штатное обновление только контейнера HUB. Сохраните путь checkpoint. После проверки HUB активируйте каталог следующей командой. Сверьте номер и ревизию предложения в мастере. Действия с Xray требуют отдельного разрешения.

```sh
sudo python3 tools/upgrade_belt_hub.py --revision "$REV" --release "$SIGNED_RELEASE"
```

На проверенном стенде выполните этот блок с UID/GID владельца state (23088), после проверки REV, SIGNED_RELEASE и HUB_STATE. Он проверяет исходный подписанный слот, полный новый комплект и ожидаемый Git SHA до атомарной смены указателя 4 → 5.

```sh
PYTHONPATH=docker/hub python3 - "$HUB_STATE" "$SIGNED_RELEASE" "$REV" <<'PY'
import fcntl, hashlib, os, shutil, sys, tempfile
from pathlib import Path
from belt_release import ASSETS, verify, verify_asset
os.umask(0o077)
state, source = map(Path, sys.argv[1:3])
key = state / "belt-agent-public-key.pem"
cache = state / "belt-release-cache"
cache.mkdir(mode=0o700, exist_ok=True)
pointer = state / "belt-release-current"
with (cache / ".refresh.lock").open("a") as lock, tempfile.TemporaryDirectory(dir=cache) as tmp:
    fcntl.flock(lock, fcntl.LOCK_EX)
    slot = pointer.read_text().strip() if pointer.exists() else None
    if slot not in (None, "4", "5"):
        raise ValueError("unexpected active sequence")
    prior = cache / ("belt-" + slot) if slot else state / "belt-release"
    raw = (prior / "belt-release.json").read_bytes()
    old = verify(raw, (prior / "belt-release.json.sig").read_bytes(), key)
    if old["sequence"] not in (4, 5):
        raise ValueError("unexpected signed baseline")
    dest = cache / "belt-5"
    stage = dest if dest.exists() else Path(tmp) / "verified"
    if not stage.exists():
        stage.mkdir(mode=0o700)
        for name in ("belt-release.json", "belt-release.json.sig", *ASSETS):
            shutil.copyfile(source / name, stage / name)
    data = verify((stage / "belt-release.json").read_bytes(), (stage / "belt-release.json.sig").read_bytes(),
                  key, minimum=old["sequence"], previous_digest=hashlib.sha256(raw).hexdigest())
    if data["sequence"] != 5 or data["revision"] != sys.argv[3]:
        raise ValueError("wrong signed release")
    for name in ASSETS:
        verify_asset(data, stage / name)
    if stage != dest:
        stage.rename(dest)
    updated = Path(tmp) / "pointer"
    updated.write_text("5\n")
    os.replace(updated, pointer)
PY
```

Откат HUB выполняется командой `sudo python3 tools/upgrade_belt_hub.py --rollback "$CHECKPOINT"`. Сохраните оба подписанных комплекта и действующий индивидуальный токен. Установленные агенты сохраняют свой счётчик anti-rollback.

## Мастер и локальный SSH

Войдите как Owner по HTTPS и откройте **Установка роутера** в главном меню. При использовании телефона заранее сверьте SSH host key устройства по доверенному каналу.

| Режим | Условия допуска |
| --- | --- |
| Новый роутер | Введите название и создайте отдельную карточку. HUB выделит ID, два UUID и пару портов. Проверьте WSS. Если требуется изменение серверного профиля, изучите предпросмотр. Применение требует подтверждения и доступного Host Adapter. Production HOLD блокирует применение. |
| Миграция | Найдите существующую карточку по названию или ID. Локальный агент должен уметь отправить индивидуальный heartbeat через HTTPS. Начать можно при недоступных старых reverse-каналах. Для исторического TCP требуется подтверждение именно сохранённого адреса, порта и пары UUID. |
| Восстановление | Выберите существующую карточку с ранее подтверждённым индивидуальным токеном. Локальная UCI должна содержать тот же HUB, токен, оба UUID и подтверждаемый профиль. Установщик использует подписанные компоненты и прежний JSON. Если повреждённый бинарник всё ещё обслуживает активную службу, для Recovery требуется её контролируемая остановка из проверенной локальной сессии по отдельному разрешению. Исправный старый агент может проходить Миграцию со своим работающим heartbeat даже при остановившемся Xray. При активной ручной остановке Xray установка заблокирована. |

Нажмите **Проверить готовность → Выдать на 15 минут → Скопировать команду**. Вставьте команду в локальную SSH-сессию и отдельно введите код в скрытом приглашении. Сверяются HTTPS, SHA256 загрузочного архива, Ed25519, fingerprint и подписанный инвентарь. Скопированная команда не содержит токена или кода. В этом приглашении HUB получает открытые host keys из локальной SSH-сессии. При подтверждении он проверяет владение ключом через реальный SSH key exchange на выделенном reverse-порту. Существующая запись оператора в belt-known_hosts должна совпадать. Запись ключей на сервер не выполняется автоматически. Этап и результат доступны на странице выбранной карточки после отключения телефона. На устройстве используйте `cat /root/.belt-mobile/result`.

Для AX3000T-Shteinberg выберите прежнюю карточку. Если сохранился только разрешённый общий токен и агент исправен, пользуйтесь Миграцией. Если агент повреждён и индивидуальное удостоверение ранее не подтверждено HUB, Recovery будет остановлен. Сначала требуется отдельное восстановление исторической идентичности по доверенной локальной копии.

Остановившийся Xray восстанавливается по предыдущей boot identity. Для исторических устройств без записи Belt допустим идентифицированный Xray 26.10.21 для проверенного ABI. Если бинарник потерян, нужен единственный непротиворечивый кэш с ожидаемым SHA256 либо сохранённая boot identity. Неизвестный ELF, неоднозначный кэш или нехватка памяти оставляют установку в HOLD. Автоматической загрузки другого Xray для миграции и Recovery нет.

При истечении или отзыве приглашения дождитесь завершения локальной пробной операции. Повторно проверьте готовность и выдайте новый код. Незавершённый установщик восстанавливается штатным подписанным ранним обработчиком. Для ручного отката завершённой операции из локального SSH используйте:

```sh
sh /root/.belt-mobile/bundle/install.sh rollback /root/.belt-mobile/bundle
```

## Физическая приёмка

1. На разрешённом тестовом устройстве зафиксируйте карточку, оба UUID и порта, boot ID, SHA256 JSON и Xray, UCI, network, firewall, Podkop, транспорт и последнюю запись журнала. Оставьте доступную локальную консоль/SSH.
2. Проверьте миграцию с выключенными исходными обратными каналами. Отдельно проверьте Recovery после потери RAM-копии и старого агента на стенде. Устройство подтверждает индивидуальную идентичность через HTTPS. Разорвите исходную SSH-сессию после передачи установки фоновому процессу.
3. Проверьте свежий индивидуальный heartbeat, точную сборку и профиль, вход в LuCI, SSH с проверенным host key, новую запись Global Logs. Сравните защищённые файлы и токен. Дважды выполните холодную загрузку со сменой boot ID и очисткой tmpfs. После каждой подтвердите точный ELF и оба канала.
4. На отдельном устройстве прервите испытание до подтверждения. Проверьте возврат прежних файлов, индивидуального токена и состояния служб. Для исходно отсутствующего агента успешный откат возвращает это исходное состояние.
5. Для Movietonn запишите время сбоя и результаты **Диагностика каналов**. Проверки LuCI, TCP, SSH banner, key exchange, host key и входа ключом HUB отображаются отдельно. Смена либо отсутствие ключа хоста блокирует аутентификацию. Для роутера с парольным входом проверьте авторизацию отдельно через штатный SSH с известным ключом хоста. Причина конкретного инцидента устанавливается по измерениям во время сбоя.
