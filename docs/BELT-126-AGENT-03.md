# Повторный пилот через HUB belt-2

Sequence 3 использует upstream v126-r10. Доставку, резервирование операции и подтверждение выполняет действующий HUB sequence 2. Для испытания нужен подписанный каталог sequence 3 и его пакеты. Образ HUB из комплекта устанавливать не требуется.

## Допуск исторического агента

SHA256 агента main Cudy `8aef149674645cc3bb24dae8b9d0a3ccb59ea065906616dba8f64398e390f8d2` соответствует файлу `files/usr/sbin/owrt-remote` в коммите `8975bf62f7dde46980c5bfea1642e6238d916ded`. В нём HTTPS heartbeat читает UCI hub_token. Работоспособность конкретного устройства доказывает свежий принятый индивидуальный heartbeat до запуска установки.

Прямой путь проверяется по работающему агенту, профилю и состоянию устройства. Стендовые исходные состояния охватывают найденный агент без маркера, v119, AGENT-01 и belt-2. Одного номера версии недостаточно для допуска других исторических модификаций. Поддерживаются штатные профили WSS/TLS и ранее локально разрешённый TCP Legacy, OpenWrt 23.05 и 24.10, при достаточной Flash/RAM, наличии команд, закреплённого ключа SSH и ключа форка. Архитектуру и ABI берите из аудита устройства.

## Проверка и подпись

Из чистого checkout итогового SHA скачайте оригинальный ZIP amd64. Используйте CI run и artifact ID из отчёта, новый выходной каталог и установленный GitHub CLI с доступом на чтение.

```sh
python3 scripts/belt-release.py verify-candidate --run "$RUN" --revision "$REV" --artifact-id "$ID" --ci-zip "$CI_ZIP" --output "$VERIFIED"
```

После допуска на доверенном подписывающем хосте выполните штатную команду и передайте на хост HUB только полученный комплект.

```sh
python3 scripts/belt-release.py sign --run "$RUN" --revision "$REV" --artifact-id "$ID" --ci-zip "$CI_ZIP" --key "$BELT_SIGNING_KEY" --output "$SIGNED_RELEASE"
```

Для закрытого пилота поместите каталог, его подпись и все три пакета из `ASSETS` в закрытое временное место на хосте. Используйте ранее закреплённый публичный ключ из state. Следующий блок выполняется владельцем state (UID/GID 23088) из checkout, с доступом на чтение к комплекту. Он повторно проверяет подпись и все пакеты, сохраняет предыдущий слот и переключает указатель под той же блокировкой, что и штатное обновление каталога.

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
    if slot not in (None, "2", "3"):
        raise ValueError("unexpected active sequence")
    prior = cache / ("belt-" + slot) if slot else state / "belt-release"
    raw = (prior / "belt-release.json").read_bytes()
    old = verify(raw, (prior / "belt-release.json.sig").read_bytes(), key)
    if old["sequence"] not in (2, 3):
        raise ValueError("unexpected signed baseline")
    dest = cache / "belt-3"
    stage = dest if dest.exists() else Path(tmp) / "verified"
    if not stage.exists():
        stage.mkdir(mode=0o700)
        for name in ("belt-release.json", "belt-release.json.sig", *ASSETS):
            shutil.copyfile(source / name, stage / name)
    data = verify((stage / "belt-release.json").read_bytes(), (stage / "belt-release.json.sig").read_bytes(),
                  key, minimum=old["sequence"], previous_digest=hashlib.sha256(raw).hexdigest())
    if data["sequence"] != 3 or data["revision"] != sys.argv[3]:
        raise ValueError("wrong signed release")
    for name in ASSETS:
        verify_asset(data, stage / name)
    if stage != dest:
        stage.rename(dest)
    updated = Path(tmp) / "pointer"
    updated.write_text("3\n")
    os.replace(updated, pointer)
PY
```

## Только main Cudy

1. Сверьте в карточке ID `main`, LuCI 18080 и SSH 19080. Закрепите ключ SSH через уже доверенный канал. Сохраните исходные SHA256 агента, Xray, действующего JSON, UCI, network, firewall и Podkop при наличии. Зафиксируйте состояние службы журналов, её загрузочных ссылок и архивов.
2. Установите публичный ключ форка по процедуре первичного доверия с `StrictHostKeyChecking=yes`, подставив порт 19080. Проверьте fingerprint `07ae393c94175269659562909b80c4a942ea29e207c948f6e15eeb8458bec506`. [Процедура внедрения ключа](BELT-126-AGENT-02A.md)
3. С терминала оператора выполните только для main следующую команду. Дождитесь сообщения об индивидуальном heartbeat, затем следующего обычного heartbeat исторического агента. После миграции зафиксируйте новый хеш UCI для сравнения с результатом установки.

   ```sh
   sudo python3 tools/migrate_belt_agent_tokens.py migrate --password --known-hosts "$TRUSTED_ROUTER_KNOWN_HOSTS" --router main
   ```

4. Откройте «Обновить роутеры», выберите только main и нажмите «Проверить готовность». Проверьте seq 3, итоговый SHA, ABI aarch64_cortex-a53, Xray 26.10.21, WSS, индивидуальный heartbeat и оба канала. При успешном аудите нажмите «Обновить выбранные» один раз.
5. Если SSH оборвётся, наблюдайте уже запущенное задание. Дождитесь отдельного heartbeat после установки. Проверьте вход в LuCI и SSH, хеши из шага 1 относительно состояния после миграции токена, службу `owrt-remote-logs`, её включение и доставку новой реальной записи. Архивы и курсоры продолжают обслуживаться историческим сборщиком.
6. При отсутствии подтверждения установщик выполняет локальный откат. Если HUB сообщает «Не подтверждено», сверьте состояние по доверенному SSH или локальной консоли. Проверьте исходные файлы, срок последнего heartbeat, применённый профиль и оба канала. При ручном откате уже завершённой операции вызовите `sh "$STAGE/install.sh" rollback "$STAGE"` из того же подписанного каталога под /root. Выполняйте это через локальный доступ либо отсоединённую сессию, поскольку перезапуск Xray прерывает reverse SSH. Для незавершённого восстановления при загрузке используйте `/etc/init.d/owrt-remote-belt-recover start` через локальную консоль. Маркер незавершённой операции требуется сохранить до успешного восстановления.

Массовый допуск требует физического результата пилота main.
