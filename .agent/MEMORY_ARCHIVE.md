# 🗄️ Архив инженерных разборов (Root Cause Analysis — Lgraph)

### RC-01: Потеря параллельных связей при узком составном ключе в БД графа (`G-06`)
- **Суть:** Ключ таблицы `edges` без поля `evidence` перезаписывал второй IPC-канал между теми же модулями.
- **Решение:** В составной `PRIMARY KEY` включено поле `evidence`.

### RC-02: Типизация сторонних пакетов `elkjs`, `lucide-react` и `mcp_types` v2 (`G-07`)
- **Суть:** Несовпадение деклараций `elkjs/lib/elk.bundled.js` при `tsc -b` и переход SDK `mcp` v2 на пакет `mcp_types` со `snake_case`-атрибутами.
- **Решение:** Добавлена декларация модуля в `vite-env.d.ts` и прямые импорты `mcp_types.ToolAnnotations`.

### RC-03: Нативный сбой C ABI при смешении разных поколений `tree-sitter` (`G-08`)
- **Суть:** Смешение ядра `tree-sitter 0.26` (ABI 15) и грамматик `0.23.2` (ABI 14).
- **Решение:** Версии синхронизированы диапазоном `>=0.23.2,<0.25.0` под единым `threading.Lock()`.

### RC-04: Наследование `ELECTRON_RUN_AS_NODE=1` от родительских Electron-IDE (`G-09`)
- **Суть:** Терминалы VS Code / Cursor / Antigravity экспортируют `ELECTRON_RUN_AS_NODE=1`, переводя дочерний `electron.exe` в режим консольного Node.js.
- **Решение:** Принудительный сброс `set ELECTRON_RUN_AS_NODE=` в `START_APP.bat` и `lgraph.cmd`.

### RC-05: Размытие весов `PageRank` на синтетических рёбрах `c4_rollup` (`G-10`)
- **Суть:** Визуальные агрегирующие рёбра `C3` попадали в расчёт кодовых зависимостей.
- **Решение:** Исключение `source_module == "c4_rollup"` и `CONTAINS` из аналитических обходов.

### RC-06: Просачивание секрета через дефолтный аргумент функции в `signature` (`G-11`)
- **Суть:** Строковый ключ в параметре по умолчанию попадал в поле `signature`, минуя очистку докстрингов.
- **Решение:** Двухконтурная санитизация всех строковых полей узлов и рёбер в парсерах и `GraphRepository`.

### RC-07: Автономный режим `MCP` без параметра `cwd` и открытого окна UI (`G-12`)
- **Суть:** Схема `mcp_config.json` не гарантирует рабочую директорию `cwd`, а при закрытом UI фоновый `Watchdog` не запущен.
- **Решение:** Самонастраивающийся загрузчик `run_mcp_server.py` + быстрая проверка метаданных файлов `is_project_disk_dirty` (`~2–4 мс`).

### RC-08: Особенности Windows Shell (`wscript.exe`, `CP866` в `.cmd`, апострофы в `powershell -Command`) (`G-14`)
- **5 Почему:**
  1. Почему `lgraph-editor:open-file` с `shell.openPath` и `build_windows_shortcuts.py` с `f-строкой` создавали риск при анализе сторонних проектов и нестандартных путях ОС?
  2. Потому что `shell.openPath` на Windows делегирует глагол `open` в `ShellExecuteExW`, где `.js` ассоциирован с `wscript.exe`, `cmd.exe` по умолчанию читает `.cmd` в `CP866`, а апостроф `'` в пути пользователя рвёт одинарную кавычку PowerShell.
  3. Почему лексический `path.resolve` пропускал симлинки внутри проекта? Потому что он не разрешает NTFS Junctions / symlinks на диске.
  4. **Корень:** Доверие строковым операциям с путями и дефолтным обработчикам оболочки Windows без канонического разрешения ФС и изоляции аргументов через `env`.
- **Решение:** Внедрены `fs.realpathSync.native` + `shell.showItemInFolder`, передача путей в PowerShell строго через `env` и переключение `chcp 65001 >nul` в `START_APP.bat` и `lgraph.cmd`.

### RC-09: Межпроцессные гонки SQLite WAL, `Fail-Closed` конфиг, кодировка `.bat`/`PowerShell` и блокировка `WinError 32` (`G-14`, `G-15`)
- **5 Почему:**
  1. Почему при конкурентной работе UI-демона и `MCP`-сервера, поломке `lgraph.yaml`, не-ASCII байтах в `SETUP.bat`, `PYTHONUTF8=1` с кириллическим `Desktop` и обновлении плагинов при открытой IDE возникали сбои?
  2. Потому что `DEFERRED`-транзакция SQLite брала блокировку записи после `SELECT revision`, ошибка YAML тихо подменялась на `[]`, `cmd.exe` сдвигал указатель на UTF-8 в `if (...)`, `powershell.exe` 5.1 выводил кириллический путь `Write-Output` в OEM `CP866` при чтении через `UTF-8`, а `shutil.rmtree` падал с `WinError 32` на финальном `os.rmdir` корневой папки плагина, удерживаемой `ReadDirectoryChangesW` watcher'ом IDE.
  3. Почему удаление заметки воскрешало старый текст, а `shutil.rmtree` оставлял пустую папку плагина? Потому что пустая `summary_ru` не синхронизировала все 3 таблицы БД, а `rmtree` удаляет вложенные файлы до попытки удалить заблокированный корень.
  4. Почему эти дефекты не ловились синтетическими тестами? Потому что мок-тесты не запускали 2 реальных процесса SQLite, дочерний Python с `PYTHONUTF8=1` на кириллической папке и Win32-дескриптор директории без `FILE_SHARE_DELETE`.
  5. **Корень:** Отсутствие явной `Fail-Closed`-политики, согласования кодировок каналов `stdout` подпроцессов и in-place обновления директорий на межпроцессных границах ОС Windows.
- **Решение:** Введены `BEGIN IMMEDIATE` до чтения ревизии с синхронной очисткой заметок и маскировкой секретов, `Fail-Closed` проверка `lgraph.yaml`, `ToolError` в `MCP` v2 и `HTTP 422` в REST, чистый ASGI `LocalPerimeterMiddleware`, посегментный блок NTFS Junctions + `taskkill /T /F`, 7-bit ASCII + `CRLF` для `.bat`, `[Console]::OutputEncoding = UTF8` в PowerShell и in-place синхронизация `_sync_plugin_dir` без удаления корневой папки плагина.


### RC-10: Переполнение `stdout`-ответа `simulate_change_impact`, шум `BaseSettings` и деградация повторного аудита в грязном контексте (`G-16`)
- **5 Почему:**
  1. Почему `simulate_change_impact` на крупных сервисах уходил в файл `output.txt`, выдавал десятки ложных контрактных партнёров на `Settings`, а фиксы после первого раунда аудита порождали непроверенные регрессии?
  2. Потому что сериализация всех соседей раздувала JSON сверх лимита инлайн-ответа MCP-клиента, `Pydantic BaseSettings` классифицировался как внешний API `DataContract`, а правки по `P0/P1` принимались по самооценке или через `send_message` тому же субагенту.
  3. **Корень:** Отсутствие жёсткого байтового бюджета JSON-ответа `MCP`, смешение конфигурационных `BaseSettings` с транспортными DTO и отсутствие запрета на переиспользование контекста аудитора после правок кода.
- **Решение:** Введён `compact_serializer.py` с бюджетом `<= 7200` байт UTF-8 и `omitted_counts`, `zlib`-сжатие `ast_json` (`PARSER_SCHEMA_VERSION = "2.4.3"`), фильтрация `BaseSettings` в `UtilityModule`, индексация модульных `UPPER_CASE`-констант, `__all__` и префиксов `APIRouter`, очистка проектов-призраков и протокол `Closed-Loop Zero-Context Re-Audit (D1–D7)` в `independent-auditor v2.1.0`.

### RC-11: Изоляция предпродового стенда `prod-fortress-auditor` на Windows (`sys.modules`, `IocpProactor`, `icacls` `WinError 5` и таблица VPS) (`G-17`)
- **5 Почему:**
  1. Почему при запуске предпродового стенда и 10 параллельных воркеров `/swarm`-Трибунала возникали риски коллизии импортов, обхода сетевой блокировки на Windows, гонки прав доступа и сдвига серверных ID?
  2. Потому что импорт `backend.*` внутри `fortress_audit/__init__.py` конфликтовал бы с пакетом `backend` проверяемого FastAPI-приложения; на Windows `asyncio` (`ProactorEventLoop`) вызывает C-методы `_overlapped` через `IocpProactor.connect`/`sendto` мимо `socket.socket.connect`; повторный вызов `icacls` в 10 параллельных процессах `verify-shard` даёт `WinError 5`; а ручной маппинг 16 правил `VPS_INGESTOR_RULE_MAP` без семантического автотеста допускал сдвиг соседних номеров `INFRA-*`.
  3. **Корень:** Неявное смешение пространства пакетов инструмента и целевого проекта, неполный перехват сетевого стека Windows `IOCP`, смешение инициализации ACL с read-only проверками и отсутствие автотеста семантической связки `vps_ingestor <-> catalog`.
- **Решение:** Пакеты `fortress_audit/__init__.py` и `sandbox_harness.py` сделаны 100% `stdlib-only` (запуск CLI через `python -P` + `scripts/__init__.py`), `LoopbackOnlySocketGuard` блокирует `connect`/`connect_ex`/`sendto`/`sendmsg`/`bind` (`0.0.0.0`/`""`), DNS и `IocpProactor.connect`/`sendto`, `open_existing_run_dir` и `verify_single_shard` сделаны 100% read-only без вызова `icacls`, `locate_safe_git_dirs` защищает от UNC `.git`, а 16 серверных правил покрыты семантическим тестом соответствия каталогу шардов.


### RC-12: Перерасход квоты Трибуналом `v1.0`, расхождение парсеров `.git/config` и однострочная симметрия маскировки секретов (`G-18`)
- **5 Почему:**
  1. Почему прогон `prod-fortress-auditor v1.0.0` сжигал до ~80% квоты премиальных моделей, а при переходе на `v2.0.0` холодный аудит выявил краевые обходы в `.git/config`, построчном поиске секретов и гидратации цитат?
  2. Потому что в `v1.0` запускались 12 тяжёлых агентов, каждый из которых читал полную карту SHA-256 в `inventory.json` и вручную перепечатывал сотни строк дословных цитат кода; регулярки над `str.splitlines()` для `.git/config` не учитывали склейку `quote = 1 - quote` (`"/""/server/share"`) и разницу разделителей строк `\x0b`/`\r` в `git/config.c`; класс `\s` в регулярках секретов пересекал `\n` только при многострочной гидратации (нарушая симметрию с построчным `static-scan`); а без белого списка `audited_files` воркер мог сослаться на локальный `.gitignore`-файл (`.env`).
  3. **Корень:** Ручная генерация детерминированных цитат силами LLM вместо CLI-гидратации по координатам `[file, start, end]`, попытка фильтровать Си-грамматику `git/config.c` строковыми регулярками (Parser Differential) и отсутствие единого инварианта `All-or-Nothing` + `repo_manifest.json` на границе гидратации.
- **Решение:** В `prod-fortress-auditor v2.0.0` внедрены `hydrate-shard` и `hydrate-arbiter` с `All-or-Nothing` проверкой в памяти до записи на диск (`-95%` выходных токенов, 4 доменных пакета на `Gemini Helium` + щадящий парный режим `< 30%` квоты), разделение лёгкого `inventory.json` и `repo_manifest.json` (`EVIDENCE_FILE_NOT_IN_MANIFEST`), префлайт `auto_facts.json` с учётом multi-stage `Dockerfile`, однострочный идемпотентный `secret_redactor.py` на `[ \t]` и посимвольный `Fail-Closed` валидатор `git_config_guard.py` по автомату `git/config.c`.


## RC-13: Слепые зоны детекции стека, JS-комментариев, `Depends(get_service)`, ASGI 3.0 `http.disconnect` и анти-халтуры (`prod-fortress-auditor v2.1.0`, 2026-12-25)
- **Симптом:** Живой стресс-скан Волны 0 на репозитории `Lgraph` и сквозная ревизия `v2.0.0` выявили: (1) ложное включение 11 из 13 `component_flags` и 5 лишних БД-драйверов из-за упоминаний слов в `.md`/`.json`, строковых литералах Python, `pyproject.toml` `description` и CSS-классах, а также ложный секрет на `"tiktoken"`; (2) пропуск маршрутов с сервисным `Depends(get_order_service)` мимо `GATE-02`; (3) вырезание Next.js `route.ts` обработчиков и сдвиг номеров строк наивным удалением JS-комментариев при наличии литерала `"image/*"`; (4) преждевременный `http.disconnect` в `AsyncLoadProbe.run_asgi` на приложениях со `Starlette BaseHTTPMiddleware`; (5) ложный `PASS` на 5 докерных правилах VPS (`INFRA-10,13,14,15,16`) при `containers_count == 0` и возможность закрывать `code`-пункты ссылками на `README.md`.
- **5 Почему:**
  1. *Почему сканер включал чужие флаги и съедал Next.js роуты?* Регулярные выражения применялись к сырому тексту всех файлов без `ast.parse`/`tomllib`, `\b@scope/pkg` не матчил `@` после кавычки (`\W <-> \W`), а `_JS_COMMENT_RE` не пропускал строковые литералы (`"image/*"` склеивался с закрывающим `*/` нижнего комментария).
  2. *Почему `Depends(get_order_service)` обходил `GATE-02`?* Любой `Depends(...)` кроме короткого списка `get_db`/`get_settings` считался авторизацией без двухпроходной AST-проверки тела зависимости и фильтрации сервисных суффиксов (`_service`, `_repo`, `_uow`).
  3. *Почему `BaseHTTPMiddleware` получал ложный `ClientDisconnect`?* `BaseHTTPMiddleware` параллельно вызывает второй `await receive()` во время работы хэндлера, а `run_asgi` возвращал `http.disconnect` немедленно, не дожидаясь финального `http.response.body` (`more_body=False`).
  4. *Почему лёгкие модели могли формально закрыть `code`-проверки или пропустить SAST-риски Волны 0?* Для `PASS` на `evidence_kind == "code"` принимались любые текстовые файлы репозитория (включая `README.md`), а у Арбитра не было сводной телеметрии `quality_signals` до записи `arbiter_compact.json`.
  5. *Почему синтетические тесты `v2.0.0` не поймали эти эффекты сразу?* Синтетические фикстуры не содержали богатой документации, вложенных строковых литералов `"image/*"` перед JSDoc и фонового `receive()`-вотчера `BaseHTTPMiddleware`.
- **Решение (`G-19`):** Выделены специализированные модули `ast_stack_detector.py` (Python AST + 2-pass Auth резолвер), `manifest_js_detector.py` (`tomllib` + PEP 508 + однопроходный `strip_js_comments` с сохранением строк 1-в-1), `code_risk_detectors.py` (AST-детекторы `async_blocking_calls`, `outbound_http_without_timeout`, `db_schema_risks`, `timing_unsafe_secret_compare`, `insecure_random_for_secret`) и `quality_signals.py`; запрещены `.md`/`.rst`-доказательства на `code`-`PASS`/`GATE-02`/`disproved_safe`; синхронизирован `response_complete` в `run_asgi`; закрыты `containers_count == 0` (`INFRA-10,13,14,15,16` -> `NEEDS_VPS`) и конъюнктивный фильтр Nginx `$http_x_forwarded_for` в `vps_readonly_audit.sh`.
