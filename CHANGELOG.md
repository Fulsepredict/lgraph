# История изменений Lgraph (Changelog)

## prod-fortress-auditor v2.1.0 + Lgraph v2.4.3 (2026-12-25)

Фокус релиза — модернизация предпродового `/swarm`-Трибунала до **`prod-fortress-auditor v2.1.0` (Ultimate Precision & Quota-Lean Helium-First)**: сокращение выходных токенов на `~95%` через CLI-гидратацию цитат, переход с 10 тяжёлых воркеров на 4 доменных пакета `Gemini Helium`, высокоточная AST/TOML/JS-детекция стека и скрытых аварий Волны 0 без ложных тревог, а также тройной барьер против «галочковой халтуры» (`quality_signals`). Полная обратная совместимость со схемами и тестами `v1.0.0` сохранена на 100%.

### 1. Экономия квоты (`-95%` выходных токенов) и безопасность Git (`v2.0.0 -> v2.1.0`)
- **CLI-гидратация цитат `hydrate-shard` и `hydrate-arbiter` (`shard_hydrator.py`, `arbiter_hydrator.py`):** воркеры записывают только компактные координаты `"refs": [["path/file.py", start, end]]`, а движок детерминированно извлекает строки с диска, редактирует секреты однострочным автоматом `[ \t]` (`secret_redactor.py`) и проверяет весь пакет `All-or-Nothing` по белому списку `repo_manifest.json` (`EVIDENCE_FILE_NOT_IN_MANIFEST`) строго до записи на диск.
- **4 доменных пакета на `Gemini Helium` (`dom-1..dom-4`):** объединение 10 шардов по смысловым доменам и щадящий парный режим (`doma` + `domb` по 2 воркера) при остатке квоты `< 30%`.
- **Автомат `git/config.c` (`git_config_guard.py`) и `repo_manifest.py`:** посимвольный `Fail-Closed` разбор `.git/config` и `config.worktree` (блокировка UNC/частичного кавычения `"/""/..."`, `\x0b`, `[include]` и опасных хуков/фильтров) с передачей `--git-dir`, `--work-tree` и `-c core.attributesFile=` на верхнем уровне `git` перед `ls-files`.

### 2. Хирургическая точность детекции Волны 0 и анти-халтура (`v2.1.0`)
- **Чистая детекция стека и 2-проходный AST-резолвер авторизации (`ast_stack_detector.py`, `manifest_js_detector.py`):** исключён шум из `.md`/`.rst`, посторонних `.json`, docstrings, CSS-классов и метаданных `description` в `pyproject.toml` (`tomllib` + PEP 508); однопроходный токенизатор `strip_js_comments` сохраняет строковые литералы (`"image/*"`, `"https://..."`) и номера строк 1-в-1; маршруты с сервисными `Depends(get_order_service)` / `Depends(get_uow)` отправляются в `GATE-02`, при поддержке `Security(...)`, `Depends(HTTPBearer())`, `Annotated[T, Depends(...)]`, `@app.websocket`, Next.js App Router `(group)` и Aiogram `.register(...)`.
- **AST-детекторы скрытых аварий (`code_risk_detectors.py`, `auto_preflight.py`, `static_security_scan.py`):** детекция блокирующих вызовов внутри `async def` (с исключением `asyncio.to_thread` / `run_in_executor`), `requests.*` без `timeout=` и `httpx` с `timeout=None`, `32-bit Integer` на `telegram_id`, `Float` на денежных колонках БД, открытых портов `services.*.ports` в `docker-compose.yml`, небезопасного по времени сравнения секретов `==` и генерации OTP/токенов через `random.*`.
- **Анти-халтурный шлюз и `quality_signals.py`:** запрет `DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS` в `validate_shard_item`, `GATE-02` (`protected_by_middleware_or_guard`) и `lead_resolutions` (`disproved_safe`), плюс предпроверка `verify --run-dir` на старте Волны 2Б (`reused_pass_citations`, `config_only_on_code_pass`, `unaddressed_wave0_risks`).
- **Стенд ASGI 3.0 и контур Linux VPS:** синхронизация `response_complete` в `AsyncLoadProbe.run_asgi` для `Starlette BaseHTTPMiddleware`, поддержка `::ffff:127.0.0.0/8`, перевод всех 5 докерных правил (`INFRA-10,13,14,15,16`) в `NEEDS_VPS` при `has_docker=True` и `containers_count == 0`, конъюнктивный фильтр спуфинга `$http_x_forwarded_for` / `$http_x_real_ip` в `vps_readonly_audit.sh` и новый тестовый набор `backend/tests/test_prod_fortress_auditor_v2.py`.

---

## v2.4.3 + prod-fortress-auditor v1.0.0 (2026-12-13)

Фокус релиза — запуск 3-го плагина экосистемы для предпродовой сертификации проектов без галлюцинаций (`prod-fortress-auditor v1.0.0`), компактность JSON-ответов `MCP` без выгрузки во внешние файлы (`<= 7.2 KB`), устранение ложных срабатываний на конфигурационных моделях `BaseSettings` и замкнутый цикл ре-аудита с чистым контекстом (`independent-auditor v2.1.0`). Все 6 публичных MCP-инструментов и их сигнатуры сохранены без ломающих изменений.

### 1. Предпродовый `/swarm`-Трибунал (`prod-fortress-auditor v1.0.0`)
- **Каталог из `352` проверок и `11` мета-ворот (`GATE-01..GATE-11`):** 10 доменных шардов (`shard_01..10.json`: архитектура, AuthN/AuthZ, инъекции и API, заголовки и секреты, Telegram Bot / Webhook / Mini App, платежи и AI/LLM, БД и мультитенантность, Docker/VPS/Supply-Chain, нагрузка/тесты/Ops, Frontend/Legal/DR) со строгой матрицей доказательств `(evidence_kind, status)` и сверкой цитат по реальным строкам диска (`<= 60` строк).
- **Изолированный `stdlib-only` движок и CLI (`scripts/fortress_audit_cli.py`):** 7 подкоманд (`catalog-stats`, `scan`, `static-scan`, `verify-shard`, `verify`, `ingest-vps`, `compile`), криптографический отпечаток неизменности репозитория `repo_manifest_sha256`, транзитивная склейка многоуровневых `APIRouter` (`prefix` + `dependencies`), 100% оффлайновый `static-scan` по умолчанию с защитой от UNC `.git` (`locate_safe_git_dirs`) и 3-ветвевой маскировкой секретов (`redact_fortress_secrets`), а также 100% read-only проверка шардов без гонок `icacls` в параллельных волнах `/swarm`.
- **Динамический loopback-стенд (`sandbox_harness.py`) и Арбитр-скептик (`swarm_tribunal.py`):** 100% `stdlib-only` стенд без коллизий `sys.modules["backend"]`, жёсткий перехватчик `LoopbackOnlySocketGuard` (блокирует внешние `connect`/`sendto`/`sendmsg`/`bind` `0.0.0.0`, DNS и Windows `IocpProactor.connect`/`sendto`), нагрузочный замер `AsyncLoadProbe`, перекрёстные наводки `cross_leads/leads_01..10.json`, запрет перекрытия боевых секретов и воспроизведённых эксплойтов (`HARD_FACT_SECRET_CONTRADICTION`, `LEAD_EXPLOIT_REPRODUCED_BUT_MARKED_PASS`) и двойной отчёт (`owner_control_passport.md` + `full_audit_registry.md`).
- **Read-Only сертификация живой Linux VPS (`vps_readonly_audit.sh` + `ingest-vps`):** чистый `LF`-скрипт без чтения `.env`/ключей/сырого `crontab`, покрывающий 16 серверных пунктов `SUPPORTED_VPS_RULE_IDS` с криптографической привязкой `snapshot_sha256` (`TAMPERED_VPS_OVERRIDES`).

### 2. Компактность, поиск и гигиена БД в `Lgraph v2.4.3`
- **Компактная сериализация `simulate_change_impact` (`<= 7200` байт UTF-8):** модуль `compact_serializer.py` удерживает ответ в инлайн-лимите MCP-клиентов без потери точности префлайта, возвращая счётчики опущенных элементов в `omitted_counts`.
- **Точность AST и `FTS5`-поиска:** классы `BaseSettings` переведены из `DataContract` в `UtilityModule` (устранён шум ложных контрактных партнёров на файлах настроек); в индекс символов и `FTS5` добавлены модульные `UPPER_CASE`-константы, экспорт `__all__` и префиксы `APIRouter`.
- **Сжатие кэша и очистка призраков:** поле `file_cache.ast_json` переведено на прозрачное `zlib`-сжатие (`PARSER_SCHEMA_VERSION = "2.4.3"`) с автоочисткой удалённых с диска проектов-призраков и телеметрией попаданий по заметкам.

### 3. Замкнутый цикл ре-аудита (`independent-auditor v2.1.0`) и тесты
- Внедрён протокол `Closed-Loop Zero-Context Re-Audit` по измерениям `D1–D7` (`D7. Регрессионный контроль правок`) с запретом `send_message` старому субагенту-аудитору после фиксов `P0/P1` и правилом `Post-APPROVED Freeze`.
- Добавлены регрессионные модули `backend/tests/test_v243_quality_and_compactness.py` и `backend/tests/test_prod_fortress_auditor.py` (`50/50` активных тестов пройдено, `82/82` файла проходят `verify_architecture_rules`, `0` циклов в `backend/**` и `scripts/**`).

---

## v2.4.2 (2026-11-19)

Фокус релиза — повышение качества итогового `diff` при работе ИИ-агентов (ловля рассинхрона контрактов и оборванных мостов), прозрачность сжатия контекста, защита периметра путей и ускорение на крупных репозиториях. Все 6 публичных MCP-инструментов и их сигнатуры сохранены без ломающих изменений.

### 1. Контрактный префлайт и покрытие мостов (`I1`, `I5`)
- **Детектор забытых партнёров и обрыва контрактов (`CONTRACT PREFLIGHT`):** в JSON-ответ `simulate_change_impact` (`preflight`, `bridge_coverage`) и в финальный отчёт `verify_architecture_rules` (`📋 CONTRACT PREFLIGHT`) добавлены проверки:
  - `unupdated_contract_partners` — изменение сигнатуры FastAPI-хэндлера, полей `Pydantic` / `SQLModel` / `TypedDict` или `@dataclass`, когда парный TypeScript-клиент не задет в правках (включая транзитивную цепочку `DataContract <-[CALLS:type_annotation]- route <-[BRIDGES_TO]- TS`);
  - `broken_bridges_vs_head` — маршруты и IPC-каналы, сшивавшиеся против `HEAD`, но исчезнувшие после переименования URL или смены HTTP-метода (устранён ложно-пустой `impact`);
  - `broken_callers_vs_head` — живые файлы на диске, продолжающие импортировать удалённый/переименованный модуль или вызывать удалённый символ.
- **Метрика `bridge_coverage`:** учёт точных, шаблонных, динамических (`unresolved_dynamic`) и несовпавших статических (`unmatched_static`) клиентских вызовов HTTP/IPC с корректным исключением функций-обёрток (`wrapper_passthrough`).
- **Усиление AST и графа вызовов:** распознавание `@dataclass` как `DataContract`, учёт полей схем в `signature_hash`, внутриязыковые рёбра по аннотациям типов (`CALLS`, `tier=VERIFIED`) с сериализацией в `file_cache` (`PARSER_SCHEMA_VERSION = "2.4.2"`), строгая изоляция `CALLS` внутри языка (без ложных склеек одноимённых методов `TS -> Python`), гейтинг по `confidence_tier` и отслеживание `tsconfig*.json` / `jsconfig.json` во всех контейнерных папках.

### 2. Прозрачная капсула контекста, умные `seeds` и масштаб 50k узлов (`I2`, `I6`, `I7`)
- **Явная омиссия и калиброванный токенизатор:** 3-корзинная оценка токенов (`ASCII` буквы / пунктуация и цифры / кириллица + `10%` страховой запас), долевые квоты секций шапки, добор компактных символов (`continue` вместо жёсткого `break`), поля `packed_uris` / `omitted_counts` / `omitted_symbols` и компактная секция `## OMITTED SUMMARY`.
- **Ранжирование без засилья хабов:** автоматическое извлечение `seeds` из `git diff` (hunks) и стеков ошибок Python/TS, сегментно-безопасный поиск путей вместо сырой подстроки, демпфирование утилитарных хабов по степени узла и режимы направления `impact:` / `understand:`.
- **Кэш ревизии и ускорение PPR:** кэширование компактного снимка ревизии графа с отпечатком заметок (`notes_stamp`) и LRU-кэш результатов PPR по `(db_path, project_id, index_revision, mode, seeds_hash)`, плюс лёгкое чтение метаданных `file_cache` без загрузки AST JSON при проверке диска. На полигоне 50k узлов (`150k` рёбер) `get_context_pack` ускорился с `4.75 с` до `~409 мс` (новые `seeds`) и `~12 мс` (LRU-кэш). Разделены тайминг и `tracemalloc` в `backend/tests/benchmark_slo.py`.

### 3. Память заметок, доверие путей и телеметрия (`I3`, `I4`, `I8`)
- **Заметки со штампами и защитой от устаревания:** идемпотентная миграция `architectural_notes` (`target_signature_hash`, `target_body_hash`, `saved_revision`, `provenance` `human`/`agent`, `ttl_days`); устаревшие и осиротевшие заметки помечаются `[STALE: ...]` без затирания свежего докстринга функции; автомиграция и канонизация `domain://...` → `c3://domain/...`; приоритет `CRITICAL`-заметок при сортировке и санитизация переводов строк/тегов.
- **Двухуровневая модель доверия путей:** раздельные списки `DENIED_EXACT_ROOTS` и `DENIED_SUBTREE_ROOTS` (с разрешением дочерних папок `Temp`), опциональный `LGRAPH_ALLOWED_ROOTS` (включая проверку `proj_<id>`), точная фильтрация `st_reparse_tag` (`NameSurrogate` `0x20000000` + `AppExecLink` `0x8000001B` — снимает ложную блокировку папок OneDrive при сохранении защиты от NTFS Junctions) и поддержка локальных путей `\\?\Drive:\...`.
- **Неблокирующая телеметрия капсулы (`packed_uris / read_uris / edited_uris`):** буферизация в памяти (`< 0.05 мс`, `0` write-lock на `lgraph.sqlite3`), сохранение в изолированную БД `*_telemetry.sqlite3` и опциональный `PostToolUse` хук `hooks.json` (`enabled: false` по умолчанию).

### 4. Плагины Antigravity и тесты
- Обновлены `antigravity-plugin/lgraph-intelligence` (`v2.4.2`), `antigravity-plugin/independent-auditor`, `.agent/skills/system-intelligence/SKILL.md`, `scripts/install_antigravity_plugin.py` и `docs/AI_INTEGRATION_GUIDE_RU.md`.
- Добавлен регрессионный модуль `backend/tests/test_phase2_quality_and_scale.py` (`32/32` активных тестов пройдено, `0` нарушений Guardrails, `0` циклов, все продуктовые файлы `<= 350` строк).

---

## v2.4.1 (2026-11-11)
- Усиление периметра локального ASGI-демона (HTTP + WebSocket `1008`, `X-Lgraph-Token`, отключение `testserver` по умолчанию), маскировка секретов в AST-кэше и заметках, `BEGIN IMMEDIATE` для межпроцессного SQLite WAL, `Fail-Closed` валидация `lgraph.yaml`, чистые 7-bit ASCII/CRLF `.bat`-лаунчеры, in-place обновление плагинов под `WinError 32` и E2E-тесты.
