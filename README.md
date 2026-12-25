<div align="center">
  <img src="frontend/public/logo.png" alt="Lgraph Logo" width="96" height="96" />
  <h1>Lgraph v2.4.3</h1>
  <p><strong>Visual Architecture Map, Cross-Language Contract Preflight, Zero-Bloat MCP &amp; Pre-Prod Fortress Audit for AI Agents</strong></p>
  <p><em>Визуальная карта архитектуры, контрактный префлайт межъязыковых мостов, автономный MCP-сервер сжатия контекста и экосистема из 3 плагинов контроля качества для нейросетей (Antigravity, Cursor, Claude Code)</em></p>
</div>

---

![Lgraph Desktop UI](docs/assets/preview_ui.png)

## Что такое Lgraph (и зачем он нужен)

**Lgraph** — локальная десктопная платформа и автономный `MCP`-сервер, решающий главную боль современной ИИ-разработки: *слепое чтение десятков файлов, обрывы контрактов между фронтендом и сервером и разрастание монолитов*.

1. **Для владельца продукта и инженера (Desktop UI на Electron + React Flow + ELK.js):**
   - Строит чистую слоистую карту архитектуры по уровням **`C2 Контейнеры → C3 Бизнес-модули → C4 Файлы и мосты`**.
   - Подсвечивает светофор рисков (`🔴 Критично / 🟡 Бизнес-логика / 🟢 База`), объясняет IT-паттерны простым языком в двуязычном **Паспорте узла** и показывает **«Рентген правок ИИ»** поверх `git diff`.
2. **Для AI-агентов (`Antigravity`, `Cursor`, `Claude Code`, `Windsurf`):**
   - Отдаёт сжатую архитектурную капсулу задачи (`Personalized PageRank` строго в рамках `token_budget`, экономя контекст в ~15–25 раз).
   - Двусторонне сшивает межъязыковые мосты (`TypeScript/React ↔ Electron IPC ↔ Python FastAPI` + общие схемы `Pydantic/SQLModel ↔ TS interface`).
   - Считает радиус зацепления правок (`signature_changes` vs `body_only_changes`) и проверяет 5 типов детерминированных машинных правил **`Guardrails`** с защитой секретов (`<REDACTED_SECRET>`) и изоляцией чужих комментариев (`<untrusted_code_doc>`).

---

## 🚀 Быстрая установка и запуск (Windows)

Требования: **Python 3.11+** и **Node.js 20+**.

```powershell
git clone https://github.com/Fulsepredict/lgraph.git
cd lgraph
SETUP.bat
```

Скрипт `SETUP.bat` автоматически:
1. Создаст `backend\venv` и установит зависимости Python (`tree-sitter`, `fastapi`, `mcp`, `pyyaml`).
2. Соберёт десктопный интерфейс `frontend/dist`.
3. Сгенерирует нативную многослойную иконку `logo.ico`, создаст ярлык **`Lgraph`** на Рабочем столе и зарегистрирует команду терминала **`lgraph`**.
4. Установит 3 плагина экосистемы (`lgraph-intelligence v2.4.3`, `independent-auditor v2.1.0` и `prod-fortress-auditor v2.1.0`) в `%USERPROFILE%\.gemini\config\plugins\`.

### Как открывать проекты в 1 клик
- **С Рабочего стола:** дважды кликните по ярлыку **`Lgraph`** (или файлу `START_APP.bat`).
- **Из терминала любой папки:** введите `lgraph .` — окно сразу откроет карту текущей директории (если окно уже открыто, оно всплывёт наверх и переключится на новую папку без запуска дубля).

---

## 🤖 6 инструментов автономного MCP-сервера (`run_mcp_server.py`)

Сервер работает через `stdio` **без параметра `cwd` и без необходимости держать окно `Lgraph` открытым** — перед каждым ответом он за `~2–4 мс` сверяет метаданные файлов на диске (`is_project_disk_dirty`) и автоматически доиндексирует свежие правки:

| Инструмент | Назначение |
| :--- | :--- |
| `get_context_pack` | Сжатая капсула контекста (`token_budget=2500`): 3-корзинная оценка токенов, секция `OMITTED SUMMARY`, `seeds` из `git diff`/traceback, демпфирование хабов, режимы `impact:`/`understand:` и кэш ревизии PPR |
| `inspect_node_or_search` | Точный техпаспорт файла/функции с соседями и мостами либо мгновенный полнотекстовый поиск `SQLite FTS5` (включая `UPPER_CASE`-константы, `__all__` и маршруты `APIRouter`) |
| `simulate_change_impact` | Компактный (`<= 7.2 KB` UTF-8 с `omitted_counts`) двусторонний радиус взрыва, `CONTRACT PREFLIGHT`, метрика `bridge_coverage` и проверка красного контура (`CRITICAL`) |
| `verify_architecture_rules` | Машинная проверка 5 предикатов `GuardrailEngine`, сводка `CONTRACT PREFLIGHT` и защита от опечаток в `only_paths` (`NO FILES MATCHED FILTER`) |
| `save_architectural_note` | Долговременная память (`architectural_notes`) со штампами `signature_hash`/`provenance`/`TTL`, пометками `[STALE]` и автоканонизацией `c3://domain/...` |
| `open_or_index_project` | Индексация проекта со сжатым `zlib`-кэшем `SHA-256` (`PARSER_SCHEMA_VERSION = 2.4.3`), автоочисткой проектов-призраков, сводкой `bridge_coverage` и защитой путей (`LGRAPH_ALLOWED_ROOTS` + `st_reparse_tag`) |

### ✨ Что нового в `v2.4.3` + `prod-fortress-auditor v2.1.0`
- **Предпродовый `/swarm`-Трибунал (`prod-fortress-auditor v2.1.0` — Ultimate Precision & Helium-First):** 3-й плагин экосистемы и `stdlib-only` движок `scripts/fortress_audit_cli.py` для доказательной предпродовой сертификации сервисов, API, Telegram-ботов, Mini Apps, платежей, ИИ/LLM, БД и Docker/VPS по **`352` пунктам**:
  - **экономия `-95%` выходных токенов (`hydrate-shard` + `hydrate-arbiter`):** 10 шардов сгруппированы в **4 доменных пакета на `Gemini Helium`** (с эконом-режимом `2×2` при квоте `< 30%`) и `All-or-Nothing` материализацией цитат по белому списку `repo_manifest.json`, а также защитой `.git/config` по автомату `git/config.c` (`git_config_guard.py`);
  - **AST-точность Волны 0 и анти-халтура (`quality_signals`):** чистая AST/`tomllib`/JS-детекция стека без шума из `.md`/`.json`/CSS, двухпроходный резолвер `Depends(...)` / `Annotated`, детекторы блокировок `async def`, отсутствующих HTTP-таймаутов, `32-bit telegram_id`, `Float`-денег, небезопасного сравнения секретов `==` и запрет `.md`-отписок на проверках кода (`DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS`);
  - **стенд ASGI 3.0 и Linux VPS (`vps_readonly_audit.sh`):** `LoopbackOnlySocketGuard` (включая `IocpProactor` и `::ffff:127.0.0.0/8`), совместимый со `Starlette BaseHTTPMiddleware` замер `AsyncLoadProbe`, `11` мета-ворот `GATE-01..GATE-11`, двойной отчёт (`owner_control_passport.md` + `full_audit_registry.md`) и 100% read-only сертификация живой Linux VPS.
- **Компактность и точность `Lgraph v2.4.3`:** жёсткий бюджет `simulate_change_impact <= 7.2 KB` UTF-8 с `omitted_counts` (всегда возвращается инлайн без сброса во внешний файл), исключение `Pydantic BaseSettings` из ложных `DataContract`-партнёров, индексация `UPPER_CASE`-констант, `__all__` и транзитивных префиксов `APIRouter`, `zlib`-сжатие `file_cache.ast_json` с `VACUUM` и автоочистка удалённых проектов-призраков.
- **Замкнутый цикл ре-аудита (`independent-auditor v2.1.0`):** протокол `Closed-Loop Zero-Context Re-Audit` по 7 измерениям `D1–D7` с запретом самоприёмки и `send_message` старому аудитору после правок `P0/P1`, раздельными бюджетами раундов и правилом `Post-APPROVED Freeze`.

Подробная история изменений — в [CHANGELOG.md](CHANGELOG.md).

### Подключение к Cursor / Claude Code (`mcp_config.json`)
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
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

📖 Подробные руководства:
- [4-слойная система качества ИИ (`GEMINI.md` + `Lgraph` + `Independent Auditor` + `Prod Fortress Auditor`)](docs/AI_INTEGRATION_GUIDE_RU.md)
- [Справочник всех 5 предикатов `lgraph.yaml` и `.lgraphignore`](.agent/skills/system-intelligence/references/lgraph_yaml_cookbook.md)

---

## 🧪 Автотесты, E2E и замер скорости (SLO)

Все тесты работают строго во временных директориях `tempfile.TemporaryDirectory()`, не затрагивая локальную базу `.lgraph_runtime`:

```powershell
# 1. Эталонные полигоны Golden Fixtures (Precision/Recall = 1.0) и самодиагностика Lgraph (все файлы <= 350 строк)
backend\venv\Scripts\python.exe backend\tests\test_golden_fixtures_and_core.py

# 2. Боевой экзамен ИИ-агента через реальный stdio подпроцесс MCP + конкурентность SQLite WAL (4 потока)
backend\venv\Scripts\python.exe backend\tests\test_ai_agent_mcp_battle.py

# 3. Замер скорости p50 / p95 и памяти Peak RAM
backend\venv\Scripts\python.exe backend\tests\benchmark_slo.py

# 4. Полные тестовые наборы предпродового Трибунала prod-fortress-auditor v1.0..v2.1 (352 пункта, гидратация, стенд, VPS)
backend\venv\Scripts\python.exe -m unittest backend.tests.test_prod_fortress_auditor
backend\venv\Scripts\python.exe -m unittest backend.tests.test_prod_fortress_auditor_v2
```

---

## 📄 Лицензия

Проект распространяется под открытой лицензией **[MIT](LICENSE)**.
