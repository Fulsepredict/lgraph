# 🧭 Полное руководство: 3-слойная система качества ИИ (`GEMINI.md` + `Lgraph v2.4.3` + `Independent Auditor v2.1.0` + `Prod Fortress Auditor v2.1.0`)

Это руководство описывает модульную систему управления качеством ИИ-агентов для **Google Antigravity 2.0**, **Cursor** и **Claude Code**.

---

## 1. Архитектура 3 слоёв (экономия контекста в ~25 раз)

Вместо одной громоздкой простыни текстовых правил в памяти модели работают **3 непересекающихся слоя** (*Progressive Disclosure* — раскрытие деталей только по мере надобности):

1. **Слой 1 — Компактные Глобальные Правила (`~/.gemini/GEMINI.md`, `~850` токенов):**
   - Задают планку **Principal Systems Engineer**, лимит размера файла `<= 350` строк, безопасность входных данных/SQL/секретов и сверку реальных версий пакетов перед поиском в сети.
   - Управляют **Коробкой из 3 передач сложности**:
     - *1-я передача (мелкая правка 1 безопасного файла):* точечное чтение -> правка -> проверка `verify_architecture_rules` (без бумажной бюрократии);
     - *2-я передача (фича / `>= 2` связанных модулей):* разведка `Lgraph` -> `Implementation Plan` -> реализация + автотесты + `verify_architecture_rules` + `CONTRACT PREFLIGHT`;
     - *3-я передача (зона `CRITICAL`, сквозные контракты `UI <-> IPC <-> API`, миграции БД, конкурентность `asyncio`/потоков, автономный режим `/goal` и `/swarm`):* плюс обязательный замкнутый цикл проверки **Независимым Red-Team Аудитором** с чистым контекстом до `0 P0, 0 P1`.

2. **Слой 2 — Три автономных глобальных плагина (`<USER_PLUGINS_DIR>/`):**
   - **`lgraph-intelligence` (`v2.4.3`)** — поднимает локальный MCP-сервер **`lgraph`** (`run_mcp_server.py`, работает без `cwd` и при закрытом окне `Lgraph` — сверяет исходники, `lgraph.yaml` и `tsconfig*.json` / `jsconfig.json` на диске за `~2–4 мс`), хранит компактное правило `rules/AGENTS.md` (с 6-строчной шпаргалкой сигнатур всех 6 MCP-инструментов, чтобы не перечитывать `.json`-схемы после `/compact`), сжатый навык `system-intelligence` (`<= 800` токенов) и опциональный хук телеметрии `hooks.json` (`"enabled": false` по умолчанию).
   - **`independent-auditor` (`v2.1.0`) — Уровень 1 (ежедневный итерационный аудит `D1–D7`):** отдельный глобальный плагин **Независимого Red-Team Аудитора** с чистым контекстом (`Cold Plan Audit` и `Cold Code Audit` + профильные чек-листы `stack_checklists.md`, 2–4 мин на раунд). В `v2.1.0` внедрён **замкнутый цикл свежего ре-аудита (Closed-Loop Zero-Context Re-Audit)**:
     - жёсткая семантика 3 вердиктов: `СОГЛАСОВАНО` = строго `0 🔴 P0, 0 🟠 P1` (единственный допуск к сдаче); `УСЛОВНО СОГЛАСОВАНО` (`0 P0, >= 1 P1`) и `НЕ СОГЛАСОВАНО` (`>= 1 P0`) требуют исправлений и нового ре-аудита;
     - явный запрет самоприёмки и запрет `send_message` старому аудитору — на каждый раунд запускается **новый** Read-Only `invoke_subagent` с `0`-контекстом и обязательным измерением **`D7. Регрессионный контроль правок`** (для `Round >= 2`), проверяющий компактный JSON `Lgraph v2.4.3` (`omitted_counts`, `preflight.passed`, `bridge_coverage`, `[STALE]`);
     - раздельные бюджеты раундов (`Cold Plan Audit <= 2`, `Cold Code Audit <= 3`, `/goal <= 4`), стоп и эскалация пользователю при пинг-понге и жёсткая **заморозка кода/тестов/конфигов после `СОГЛАСОВАНО`** (без правок ради косметических `🟡 P2`; запись итогов в `.agent/MEMORY.md` разрешена).
   - **`prod-fortress-auditor` (`v2.1.0`) — Уровень 2 (полный предпродовый `/swarm`-Трибунал без галлюцинаций, Ultimate Precision & Helium-First):** тяжёлая доказательная сертификация перед релизом крупных боевых систем (`300–500+` файлов: веб-сервисы, FastAPI, Next.js, Telegram-боты, Mini Apps, платежи, ИИ/LLM, БД, Docker/VPS):
     - **352 уникальных пункта (10 шардов в 4 доменных пакетах на `Gemini Helium`)** + **11 мета-ворот (`GATE-01..GATE-11`)** со строгим инвариантом `0` общих записываемых файлов (`dom-1..dom-4` [или эконом-пары `doma`/`domb` при квоте `< 30%`], `sandbox`, `arbiter`) и CLI-гидратацией цитат `hydrate-shard` / `hydrate-arbiter` (`-95%` выходных токенов, `All-or-Nothing` по `repo_manifest.json`);
     - **детерминированный движок `scripts/fortress_audit/` (`fortress_audit_cli.py`)**: чистая AST/TOML/JS-детекция стека и скрытых аварий Волны 0 (`auto_facts.json` + `code_risk_facts`), защита `.git/config` автоматом `git/config.c`, двухпроходная сшивка авторизации `Depends(...)` / `Annotated`, запрет `.md`-отписок на проверках кода и телеметрия анти-халтуры `quality_signals` для Арбитра;
     - **изолированный стенд Волны 2А (`LoopbackOnlySocketGuard` + `AsyncLoadProbe`, `100% stdlib-only`)**: блокирует любые не-loopback соединения (включая `0.0.0.0`, DNS, `AF_UNIX` вне `tempfile` и Windows `IocpProactor`), совместим с ASGI 3.0 `Starlette BaseHTTPMiddleware`, прогоняет активные атаки, PoC по междоменным наводкам `[LEAD]` и измеряет `RPS`, `p50/p95/p99`, `5xx`, лаг `asyncio` event loop и память `tracemalloc`;
     - **Фаза 4Б (`vps_readonly_audit.sh` -> `ingest-vps`)**: 100% read-only скрипт снимает конфигурацию живой Linux VPS (порты, firewall, SSH, TLS, Nginx/Caddy со строгой проверкой `$http_x_forwarded_for`, запущенные Docker-контейнеры без секретов окружения, бэкапы, логи, ресурсы, NTP) в `<run_dir>/vps_snapshot.json`, криптографически закрывая серверные пункты `[?]` до статуса `FORTRESS_CERTIFIED` и выпуская `owner_control_passport.md` + `full_audit_registry.md`.

3. **Слой 3 — Локальный контур проекта (`lgraph.yaml` + `.agent/MEMORY.md <= 150` строк):**
   - Машинные инварианты (размеры файлов, запрет циклов, шлюзы, запрещённые конструкции) проверяются кодом `GuardrailEngine` с расходом **`0` токенов** и точностью **100%**.
   - В `.agent/MEMORY.md` хранятся только паспорт проекта и короткие доменные предохранители, а разборы инцидентов уходят в `.agent/MEMORY_ARCHIVE.md`.

---

## 1.1. Два уровня аудита: когда какой запускать

| Критерий | `independent-auditor v2.1.0` (Уровень 1) | `prod-fortress-auditor v2.1.0` (Уровень 2) |
| :--- | :--- | :--- |
| **Назначение** | Ежедневные итерации фич, рефакторинга и планов (3-я передача) | Полная предпродовая сертификация релиза и серверного контура |
| **Охват проверок** | Матрица `D1–D7` + профильные чек-листы изменённого диффа | **352 пункта** (10 шардов в 4 пакетах) + **11 ворот `GATE-01..GATE-11`** |
| **Исполнение** | Одиночный Zero-Context `invoke_subagent` (`2–4` мин) | Нативный `/swarm`-Трибунал (`4` пакета `Gemini Helium` + `hydrate-shard` + `sandbox` + `arbiter`) или `run_workflow` |
| **Динамика и VPS** | Локальные автотесты и `verify_architecture_rules` | `LoopbackOnlySocketGuard` пентест + `AsyncLoadProbe` + `vps_readonly_audit.sh` (`ingest-vps`) |
| **Итоговый допуск** | `СОГЛАСОВАНО (0 🔴 P0, 0 🟠 P1)` | `RELEASE_BLOCKED` -> `REPO_READY_PENDING_VPS` -> `FORTRESS_CERTIFIED` |

---

## 2. Быстрая установка и живая перезагрузка в Antigravity 2.0

Запустите установщик из корня клонированного репозитория `Lgraph`:

```powershell
python scripts/install_antigravity_plugin.py
```

Скрипт скопирует все 3 плагина (`lgraph-intelligence v2.4.3`, `independent-auditor v2.1.0` и `prod-fortress-auditor v2.1.0`) в `%USERPROFILE%\.gemini\config\plugins\` (POSIX: `~/.gemini/config/plugins/`) и автоматически подставит локальный путь к Python, `run_mcp_server.py` в `mcp_config.json`, `scripts/lgraph_telemetry_hook.py` в `hooks.json` (сохраняя `"enabled": false`), путь к `stack_checklists.md` в `independent-auditor` и POSIX-пути к CLI/каталогу в `prod-fortress-auditor`.

### Живая перезагрузка без рестарта приложения (Antigravity 2.0)
1. Откройте панель **Skills & Customizations**.
2. Найдите `lgraph-intelligence` (`customization://lgraph-intelligence`), `independent-auditor` (`customization://independent-auditor`) и `prod-fortress-auditor` (`customization://prod-fortress-auditor`).
3. Переключите тумблер **Выкл -> Вкл** (*Off -> On*) — Antigravity 2.0 сразу применит обновлённые правила, навыки, `hooks.json` и перезапустит MCP-сервер `lgraph`.

### Хранилище, телеметрия (`hooks.json`) и периметр (`LGRAPH_ALLOWED_ROOTS`)
- **Компактное хранилище (`v2.4.3`):** кэш `file_cache` сжимается через `zlib` (с защитой от decompression bomb), минифицированные/генерированные JS-бандлы (`*.min.js`, Vite/Webpack-чанки, однострочные бандлы `> 20 КБ`) автоматически отфильтровываются, а `open_or_index_project` безопасно очищает удалённые проекты-призраки из всех 7 таблиц.
- **Телеметрия промахов капсулы (`I8`):** внутрипроцессный сбор `packed_uris / read_uris / edited_uris` в MCP работает за `< 0.5 мс` в отдельном файле `*_telemetry.sqlite3`, сбрасывается даже при полном `verify_architecture_rules` (без `only_paths`) и разделяет задачи по `YYYY-MM-DD:<sha7>` с поддержкой git worktree (`/swarm`). Чтобы учитывать также прямые вызовы `read_file` и `edit_file`, откройте `<USER_PLUGINS_DIR>/lgraph-intelligence/hooks.json`, замените `"enabled": false` на `"enabled": true` и перезапустите плагин.
- **Белый список рабочих папок (`LGRAPH_ALLOWED_ROOTS`):** ограничьте индексацию и чтение конкретными корнями через переменную `LGRAPH_ALLOWED_ROOTS` в `env` файла `mcp_config.json` (разделитель `;` в Windows, `:` в POSIX). Системные/секретные директории и симлинки/NTFS Junctions заблокированы по умолчанию; папки **OneDrive** поддерживаются корректно.

---

## 3. Шпаргалка по 6 инструментам MCP-сервера `lgraph` (`v2.4.3`)

Набор и сигнатуры всех **6 публичных MCP-инструментов** сохранены на 100% без ломки совместимости (краткая 6-строчная шпаргалка параметров также встроена в `rules/AGENTS.md`):

| Инструмент и параметры | Когда вызывает агент | Что возвращает и чем защищает (`v2.4.3`) |
| :--- | :--- | :--- |
| `get_context_pack(project_root_or_id, focus_queries?, token_budget?)` | **В начале задачи** (до чтения сырых файлов) | Сжатую капсулу в `token_budget`: активные правила, заметки `C3`/`C4` (`CRITICAL` первыми, метки `[STALE: ...]`), мосты, символы по направленному `PageRank` (`impact:` / `understand:`, seeds из `git diff` / `traceback`) и подвал **`OMITTED SUMMARY`** |
| `inspect_node_or_search(project_root_or_id, query_or_uri, max_depth?)` | Для точечного осмотра **1 файла/функции** или поиска | Компактный JSON (`<= 7.2 КБ` с `omitted_counts`): техпаспорт узла с соседями и мостами либо поиск `SQLite FTS5` по символам, константам `UPPER_CASE`, `__all__` и 100% маршрутов HTTP/IPC (включая backend-only FastAPI) + `"hint"` при пустом результате |
| `simulate_change_impact(project_root_or_id, target_uris_or_paths?, git_diff_text?)` | **Перед правкой** и при изменении контрактов **после правки** | Компактный JSON (`<= 6 500` симв. / `<= 7.2 КБ` UTF-8, `0` сбросов в `output.txt`, все `17` ключей + `omitted_counts`): двусторонние мосты, `signature_changes`, **`bridge_coverage`**, чистый **`preflight`** (без ложных тревог на FastAPI `Depends`/`Security` и `BaseSettings`) и `red_zone_touched` |
| `verify_architecture_rules(project_root_or_id, only_paths?)` | **Обязательно после написания кода** (и внутри Аудитора) | Вердикт `✅ ALL GUARDRAILS PASSED` или `❌ GUARDRAIL VIOLATIONS FOUND (N)`, блок **`📋 CONTRACT PREFLIGHT`**, защиту `NO FILES MATCHED FILTER` и сброс телеметрии `YYYY-MM-DD:<sha7>` даже без `only_paths` |
| `save_architectural_note(project_root_or_id, target_uri, summary_ru, risk_level?)` | После создания **нового модуля** (`c3://domain/<контейнер>/<папка>`) или критического файла | Авто-нормализует относительные пути (`#L10-L20`, `File`, `DomainModule`), сохраняет паспорт со структурными штампами для символов, `File` и `DomainModule` (`provenance="agent"`, `ttl_days=90`) и защитой от перезаписи и ложного `[STALE]` |
| `open_or_index_project(project_root)` | При первом открытии проекта или запросе полной сводки | Полную статистику узлов, связей, **`bridge_coverage`**, сжатый `zlib`-кэш и автоматическую очистку проектов-призраков (`pruned_ghost_projects`) |

---

## 4. Подключение к Cursor / Claude Code / Windsurf

Для IDE, использующих стандартный `mcp_config.json` (замените `<PATH_TO_LGRAPH>` и `<PATH_TO_WORKSPACES>` на фактические пути):

```json
{
  "mcpServers": {
    "lgraph": {
      "command": "<PATH_TO_LGRAPH>\\backend\\venv\\Scripts\\python.exe",
      "args": [
        "<PATH_TO_LGRAPH>\\run_mcp_server.py"
      ],
      "env": {
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "LGRAPH_ALLOWED_ROOTS": "<PATH_TO_WORKSPACES>"
      }
    }
  }
}
```
*(Поле `LGRAPH_ALLOWED_ROOTS` опционально — удалите его, если хотите разрешить индексацию любых пользовательских проектов вне системных каталогов.)*

---

## 5. Стартовый шаблон `lgraph.yaml` для новых проектов

Подробный справочник всех 5 предикатов, `bridge_adapters`, `@dataclass` и `LGRAPH_ALLOWED_ROOTS` находится в [`antigravity-plugin/lgraph-intelligence/skills/system-intelligence/references/lgraph_yaml_cookbook.md`](../antigravity-plugin/lgraph-intelligence/skills/system-intelligence/references/lgraph_yaml_cookbook.md):

```yaml
bridge_adapters:
  http_wrappers:
    - caller_name: "apiFetch"
      prepend_prefix: "/api"

guardrails:
  - rule_id: "GR-MAX-SIZE"
    title: "Лимит анти-монолита размера файла (<= 350 строк)"
    severity: "blocker"
    scope: "*.py,backend/**,frontend/src/**,electron/**"
    exclude_scope: "**/tests/**,**/migrations/**"
    predicate_type: "max_file_lines"
    predicate_params:
      max_lines: 350
    rationale_ru: "Крупные файлы перегружают контекст ИИ и повышают риск скрытых поломок при правках."
    remediation_ru: "Разделите модуль на небольшие файлы с одной чёткой ответственностью."

  - rule_id: "GR-NO-CYCLES"
    title: "Запрет циклических импортов между модулями"
    severity: "blocker"
    scope: "backend/**,frontend/src/**"
    predicate_type: "no_cycles"
    predicate_params: {}
    rationale_ru: "Циклические импорты приводят к сбоям запуска и непредсказуемому порядку инициализации."
    remediation_ru: "Вынесите общие схемы и интерфейсы в отдельный базовый модуль."
```
