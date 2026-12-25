# 🧠 Память проекта: Lgraph (Architecture, Contract & Context Intelligence)

**Дата последнего обновления:** 2026-12-25
**Версия:** `v2.4.3` (`prod-fortress-auditor v2.1.0`) | **Правил-предохранителей (G):** `19` (разборы инцидентов — в `.agent/MEMORY_ARCHIVE.md`)

---

## 📋 Паспорт проекта
- **Назначение:** локальная платформа визуализации архитектуры (`C2..C4`), сшивки межъязыковых мостов (`BridgeLinker`), машинно-проверяемых правил (`GuardrailEngine`), сжатия контекста для AI-агентов (`MCP`) и экосистемы из 3 плагинов качества (`lgraph-intelligence`, `independent-auditor`, `prod-fortress-auditor`).
- **Сетевая изоляция:** демон FastAPI работает строго на `127.0.0.1:8765` с заголовком `X-Lgraph-Token`, dev-сервер Vite — на `127.0.0.1:5179`.
- **Дизайн-код и запуск:** Windows 10/11 / Linux / macOS, графитовая палитра (`#0E0E10` / `#141417`), фирменный рубиновый знак `logo.png` / `logo.ico`; быстрый старт через `START_APP.bat`, ярлык Рабочего стола или консольную команду `lgraph .`.

---

## 🛡️ ПРАВИЛА-ПРЕДОХРАНИТЕЛИ (Guardrails)

- **G-01 (Изоляция периметра):** Никаких правок вне целевой директории без явного согласия пользователя; служебная база и токен хранятся строго в `.lgraph_runtime/` вне Git.
- **G-02 (План до кода):** На изменения `>= 2` модулей сначала составляется `Implementation Plan` с точным списком команд проверки.
- **G-03 (Анти-монолит `<= 350` строк):** Ни один продуктовый файл `.py`, `.ts`, `.tsx`, `.cjs` не превышает `350` строк (`GR-LGRAPH-SIZE`).
- **G-04 (Изолированные тесты и честные SLO):** Все автотесты работают строго в `tempfile.TemporaryDirectory()`, не задевая рабочую базу `.lgraph_runtime`.
- **G-05 (Безопасность локального API и комментариев):** Демон слушает только `127.0.0.1` + `X-Lgraph-Token`; чужие докстринги всегда оборачиваются в `<untrusted_code_doc>`.
- **G-06 (Составной первичный ключ рёбер `RC-01`):** Первичный ключ таблицы `edges` обязан включать `evidence`, чтобы параллельные каналы/маршруты между двумя файлами не затирали друг друга.
- **G-07 (Точные сигнатуры пакетов `RC-02`):** В Python SDK `mcp` v2 модели `InitializeResult` и `ToolAnnotations` импортируются из `mcp_types` со `snake_case`-полями (`read_only_hint`).
- **G-08 (Единое поколение C ABI `tree-sitter` `RC-03`):** Все пакеты `tree-sitter*` в `requirements.txt` фиксируются внутри `<0.25.0`, а экземпляры `Parser` вызываются под `threading.Lock()`.
- **G-09 (Сброс `ELECTRON_RUN_AS_NODE` и пропуск комментариев `RC-04`):** Во всех лаунчерах `electron.exe` очищать `set ELECTRON_RUN_AS_NODE=`, а в `ast_forbidden_regex` пропускать строки комментариев.
- **G-10 (Фильтрация визуальных рёбер `RC-05`):** Графовые предикаты, `PageRank` и обход соседей обязаны игнорировать синтетические рёбра `c4_rollup` и `CONTAINS`.
- **G-11 (Двойной барьер маскировки секретов `RC-06`):** `redact_inline_secrets(...)` применяется к `summary_ru`, `signature` и `evidence` как в парсерах AST, так и централизованно в `GraphRepository.save_full_index_atomic`.
- **G-12 (Автономность `MCP` без `cwd` `RC-07`):** Точка входа `run_mcp_server.py` сама выставляет `sys.path`, пишет логи строго в `sys.stderr`, проверяет `is_project_disk_dirty` перед ответом и отклоняет пустой фильтр `only_paths` предупреждением `WARNING: NO FILES MATCHED FILTER`.
- **G-13 (Гигиена открытого кода):** В коммиты репозитория запрещено включать личные пути профиля ОС (`%USERPROFILE%\...`) и названия закрытых внешних проектов — использовать маркеры `<PATH_TO_LGRAPH>` и скрипт `scripts/install_antigravity_plugin.py`.
- **G-14 (Безопасность оболочки Windows, PowerShell UTF-8 и in-place плагины `RC-08`):** В `lgraph-editor:open-file` проверять `fs.realpathSync.native` и вызывать только `shell.showItemInFolder`; пути и текст в PowerShell передавать через `env` при `[Console]::OutputEncoding = UTF8`, а папки плагинов обновлять in-place без `shutil.rmtree` на корневой папке (`WinError 32` от watcher IDE).
- **G-15 (Межпроцессный `BEGIN IMMEDIATE`, `Fail-Closed` конфиг и чистота `.bat` `RC-09`):** Запись в SQLite WAL всегда открывать через `BEGIN IMMEDIATE` до чтения ревизии; поломка `lgraph.yaml` обязана возвращать ошибку вместо сброса правил в `[]`;
  `.bat`-лаунчеры держать в 7-bit ASCII с `CRLF`; в `MCP` v2 бросать `ToolError`.
- **G-16 (Компактность `MCP <= 7.2 KB`, `BaseSettings` и замкнутый цикл ре-аудита `RC-10`):** Ответ `simulate_change_impact` держать `<= 7200` байт UTF-8 с `omitted_counts`; классы `BaseSettings` исключать из `DataContract` (`UtilityModule`); после правок по `P0/P1` всегда запускать свежий Zero-Context `invoke_subagent` (без `send_message` старому аудитору).
- **G-17 (Изоляция `stdlib-only` стенда, `IocpProactor` и Read-Only верификация `fortress_audit` `RC-11`):** `scripts/fortress_audit/__init__.py` и `sandbox_harness.py` держать 100% `stdlib-only` (без импорта `backend.*` ради отсутствия коллизии `sys.modules["backend"]`, запуск CLI с `python -P`), в `LoopbackOnlySocketGuard` перехватывать `IocpProactor.connect`/`sendto`, `open_existing_run_dir`/`verify_single_shard` держать 100% read-only без повторного `icacls` (`WinError 5`), а 16 ID `VPS_INGESTOR_RULE_MAP` сверять 1-в-1 с каталогом шардов.

- **G-18 (Автомат `git/config.c`, однострочный `[ \t]` редактор секретов и `All-or-Nothing` гидратация `v2.0.0` `RC-12`):** Перед вызовом `git ls-files` проверять `config`/`config.worktree` посимвольным автоматом `git/config.c` (`git_config_guard.py`, блок `"/""/..."`, `\x0b`/`\r`, `[include]`); в `secret_redactor.py` использовать `[ \t]` вместо `\s`; в `hydrate-shard`/`hydrate-arbiter` проверять весь пакет по белому списку `repo_manifest.json` (`EVIDENCE_FILE_NOT_IN_MANIFEST`) строго до записи на диск.
- **G-19 (Точность AST/JS-токенизатора стека, ASGI `response_complete` и анти-халтура `v2.1.0` `RC-13`):** Детекцию `component_flags` вести строго по `ast.parse`/`tomllib`/однопроходному токенизатору `strip_js_comments` (сохраняющему литералы `"image/*"`/`"https://..."` и строки 1-в-1) без скана `.md`/`.json`/CSS; в `Depends(...)` отсекать сервисные суффиксы `_service`/`_repo`/`_uow`; запрещать `.md`-доказательства на `code`-`PASS`/`GATE-02`/`disproved_safe`; в `AsyncLoadProbe.run_asgi` ждать `response_complete` до `http.disconnect`; при `has_docker=True` и `containers_count == 0` переводить `INFRA-10,13,14,15,16` в `NEEDS_VPS`.
