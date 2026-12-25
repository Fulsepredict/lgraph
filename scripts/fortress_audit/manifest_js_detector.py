"""
Точный детектор манифестов (`package.json`, `pyproject.toml`, `Pipfile`, `requirements*.txt`),
JS/TS/HTML-импортов и Next.js App Router с сохранением строковых литералов и номеров строк (`v2.1.0`).

Инварианты:
1. Однопроходный токенизатор `strip_js_comments` сохраняет `"image/*"`, `"https://..."` и `` `...` ``,
   заменяя в комментариях `//` и `/*...*/` все символы кроме `\\n` на пробелы (смещения и строки 1-в-1).
2. `pyproject.toml` и `Pipfile` парсятся через `tomllib.loads` без ложных срабатываний на `description`/`keywords`,
   с PEP 508 нормализацией дефисных PyPI-имён (`psycopg2-binary`, `python-telegram-bot`, `google-genai` и др.).
3. Scoped-импорты JS (`@twa-dev/sdk`, `@nestjs/common`, `@sendgrid/mail`, `@tonconnect/ui`) распознаются в кавычках
   `import`/`export`/`require(...)`, не реагируя на CSS-классы (`table-stripe`) или HTML-текст (`express delivery`).
"""

from __future__ import annotations

import json
import re
import tomllib
from typing import Any

from .ast_stack_detector import PY_DRIVERS, PY_IMPORT_FLAGS
from .models_and_paths import normalize_http_endpoint_key

_PYPI_PKG_ALIASES: dict[str, str] = {
    "python_telegram_bot": "telegram", "pytelegrambotapi": "telebot", "google_genai": "genai",
    "google_generativeai": "genai", "langchain_openai": "openai", "langchain_anthropic": "anthropic",
    "strawberry_graphql": "strawberry", "ariadne_graphql": "ariadne", "python_socketio": "socketio",
    "psycopg2_binary": "psycopg2", "psycopg_binary": "psycopg", "tortoise_orm": "tortoise",
}
_JS_PKG_TO_FLAG: dict[str, str] = {
    "express": "has_http_endpoints", "fastify": "has_http_endpoints", "hono": "has_http_endpoints",
    "@nestjs/core": "has_http_endpoints", "@nestjs/common": "has_http_endpoints", "koa": "has_http_endpoints",
    "telegraf": "has_telegram_bot", "grammy": "has_telegram_bot", "node-telegram-bot-api": "has_telegram_bot",
    "@twa-dev/sdk": "has_miniapp", "@telegram-apps/sdk": "has_miniapp", "@telegram-apps/sdk-react": "has_miniapp",
    "@telegram-apps/bridge": "has_miniapp", "stripe": "has_payments", "@stripe/stripe-js": "has_payments",
    "@stripe/react-stripe-js": "has_payments", "@tonconnect/ui": "has_payments", "@tonconnect/ui-react": "has_payments",
    "@tonconnect/sdk": "has_payments", "yookassa": "has_payments", "openai": "has_llm_ai",
    "@anthropic-ai/sdk": "has_llm_ai", "@google/genai": "has_llm_ai", "@google/generative-ai": "has_llm_ai",
    "langchain": "has_llm_ai", "@langchain/core": "has_llm_ai", "graphql": "has_graphql",
    "@apollo/server": "has_graphql", "@apollo/client": "has_graphql", "@grpc/grpc-js": "has_grpc",
    "nodemailer": "has_email_smtp", "@sendgrid/mail": "has_email_smtp", "resend": "has_email_smtp",
    "multer": "has_file_uploads", "formidable": "has_file_uploads", "busboy": "has_file_uploads",
    "ws": "has_websockets", "socket.io": "has_websockets", "socket.io-client": "has_websockets",
}
_PKG_JSON_ONLY_FLAGS: dict[str, str] = {"next": "has_http_endpoints", "ai": "has_llm_ai"}
_JS_STR_OR_COMMENT_RE = re.compile(
    r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/"""
)
_JS_ESM_IMPORT_RE = re.compile(
    r"""\b(?:import|export)\s*(?:[\w*{}\s,$]*?\bfrom\s*)?['"](@[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+)['"/]"""
)
_JS_DYN_IMPORT_RE = re.compile(
    r"""\b(?:import|require)\s*\(\s*['"](@[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+)['"/]"""
)
_JS_RUNTIME_FLAG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("has_miniapp", re.compile(r"(?:Telegram\.WebApp|\btgWebAppData\b|\.initData(?:Unsafe)?\b)")),
    ("has_llm_ai", re.compile(r"\bnew\s+(?:OpenAI|Anthropic|GoogleGenAI)\s*\(")),
    ("has_graphql", re.compile(r"\bnew\s+(?:GraphQLSchema|ApolloServer|ApolloClient)\s*\(")),
    ("has_websockets", re.compile(r"\bnew\s+(?:WebSocketServer|ws\.Server)\s*\(")),
)
_NEXT_APP_ROUTE_RE = re.compile(r"(?:^|/)app/((?:.+/)?)route\.(?:ts|tsx|js|jsx|mjs)$")
_NEXT_HANDLER_RE = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\b|"
    r"\bexport\s+const\s+(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s*="
)


def strip_js_comments(text: str) -> str:
    """Удаляет `//` и `/*...*/` вне строковых/шаблонных литералов, сохраняя `\\n` и смещения символов 1-в-1."""
    return _JS_STR_OR_COMMENT_RE.sub(
        lambda m: m.group(1) if m.group(1) is not None else re.sub(r"[^\n]", " ", m.group(0)),
        text,
    )


def _record_py_pkg_spec(raw_spec: str, rel_posix: str, add_ev: Any, orm_drivers: set[str]) -> None:
    head = re.split(r"[\s\[=<>!~;@]", raw_spec.strip(), maxsplit=1)[0]
    norm = re.sub(r"[-_.]+", "_", head.lower()).strip("_")
    if not norm or norm == "python":
        return
    mapped = _PYPI_PKG_ALIASES.get(norm, norm)
    if mapped in PY_IMPORT_FLAGS:
        add_ev(PY_IMPORT_FLAGS[mapped], rel_posix)
    if mapped in PY_DRIVERS:
        orm_drivers.add("psycopg" if mapped == "psycopg2" else mapped)


def _extract_toml_dep_specs(text: str) -> list[str]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    specs: list[str] = []
    if isinstance(proj := data.get("project"), dict):
        specs.extend(s for s in (proj.get("dependencies") or []) if isinstance(s, str))
        for grp in (proj.get("optional-dependencies") or {}).values() if isinstance(proj.get("optional-dependencies"), dict) else ():
            specs.extend(s for s in (grp or []) if isinstance(s, str))
    if isinstance(dgroups := data.get("dependency-groups"), dict):
        for grp in dgroups.values():
            specs.extend(s for s in (grp or []) if isinstance(s, str))
    if isinstance(poetry := ((data.get("tool") or {}).get("poetry") if isinstance(data.get("tool"), dict) else None), dict):
        for sec in (poetry.get("dependencies"), poetry.get("dev-dependencies")):
            specs.extend(str(k) for k in (sec or {}) if isinstance(sec, dict))
        for grp in (poetry.get("group") or {}).values() if isinstance(poetry.get("group"), dict) else ():
            if isinstance(grp, dict) and isinstance(gdeps := grp.get("dependencies"), dict):
                specs.extend(str(k) for k in gdeps)
    for pip_sec in ("packages", "dev-packages"):
        if isinstance(psec := data.get(pip_sec), dict):
            specs.extend(str(k) for k in psec)
    return specs


def _scan_js_code_signals(js_code: str, rel_posix: str, add_ev: Any, orm_drivers: set[str]) -> None:
    if "telegram-web-app.js" in js_code:
        add_ev("has_miniapp", rel_posix)
    for rx in (_JS_ESM_IMPORT_RE, _JS_DYN_IMPORT_RE):
        for m in rx.finditer(js_code):
            dl = m.group(1).lower()
            if dl in _JS_PKG_TO_FLAG:
                add_ev(_JS_PKG_TO_FLAG[dl], rel_posix)
            if dl in {"prisma", "@prisma/client"}:
                orm_drivers.add("prisma")
            elif dl in {"redis", "ioredis"}:
                orm_drivers.add("redis")
    for flag_k, rx in _JS_RUNTIME_FLAG_PATTERNS:
        if rx.search(js_code):
            add_ev(flag_k, rel_posix)


def collect_manifest_or_frontend_signals(
    rel_posix: str, low_name: str, sfx: str, text: str, add_ev: Any, orm_drivers: set[str]
) -> list[dict[str, Any]]:
    """Извлекает сигналы стека из манифестов (`package.json`, `pyproject.toml`, `requirements*.txt`, `.sql`, JS/TS/HTML) и Next.js роуты."""
    next_endpoints: list[dict[str, Any]] = []
    if low_name == "package.json":
        try:
            pkg = json.loads(text)
        except json.JSONDecodeError:
            return next_endpoints
        deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})} if isinstance(pkg, dict) else {}
        for dep_k in deps:
            dl = str(dep_k).lower()
            if flag_name := (_JS_PKG_TO_FLAG.get(dl) or _PKG_JSON_ONLY_FLAGS.get(dl)):
                add_ev(flag_name, rel_posix)
            if dl in {"prisma", "@prisma/client"}:
                orm_drivers.add("prisma")
            elif dl in {"redis", "ioredis"}:
                orm_drivers.add("redis")
        return next_endpoints

    if low_name in {"pyproject.toml", "pipfile"}:
        for spec in _extract_toml_dep_specs(text):
            _record_py_pkg_spec(spec, rel_posix, add_ev, orm_drivers)
        return next_endpoints

    if low_name.startswith("requirements") and sfx in {".txt", ".in"}:
        for line in text.splitlines():
            clean = line.split("#", 1)[0].strip()
            if clean and not clean.startswith("-"):
                _record_py_pkg_spec(clean, rel_posix, add_ev, orm_drivers)
        return next_endpoints

    if sfx == ".sql" or low_name == "schema.prisma":
        if low_name == "schema.prisma":
            orm_drivers.add("prisma")
        if re.search(r"\b(?:tenant_id|organization_id|ENABLE\s+ROW\s+LEVEL\s+SECURITY)\b", text, re.I):
            add_ev("has_multitenancy", rel_posix)
        return next_endpoints

    if sfx == ".html":
        html_clean = re.sub(r"<!--[\s\S]*?-->", " ", text)
        if re.search(r"<script\b[^>]*telegram-web-app\.js", html_clean, re.I):
            add_ev("has_miniapp", rel_posix)
        for sm in re.finditer(r"<script\b[^>]*>([\s\S]*?)</script>", html_clean, re.I):
            _scan_js_code_signals(strip_js_comments(sm.group(1)), rel_posix, add_ev, orm_drivers)
        return next_endpoints

    if sfx in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}:
        stripped_code = strip_js_comments(text)
        _scan_js_code_signals(stripped_code, rel_posix, add_ev, orm_drivers)
        if m_next := _NEXT_APP_ROUTE_RE.search(rel_posix):
            raw_segs = [s for s in m_next.group(1).split("/") if s and not (s.startswith("(") and s.endswith(")")) and not s.startswith("@")]
            norm_segs = [re.sub(r"^\[\[\.\.\.(.+)\]\]$|^\[\.\.\.(.+)\]$|^\[(.+)\]$", lambda m: "{" + (m.group(1) or m.group(2) or m.group(3)) + "}", s) for s in raw_segs]
            route_path = "/" + "/".join(norm_segs) if norm_segs else "/"
            for hm in _NEXT_HANDLER_RE.finditer(stripped_code):
                method = (hm.group(1) or hm.group(2) or "GET").upper()
                key = normalize_http_endpoint_key(method, route_path)
                has_auth = bool(re.search(r"\b(?:auth|getServerSession|currentUser|verifyToken|requireAuth)\b", stripped_code))
                next_endpoints.append({"key": key, "method": method, "path": key.split(" ", 1)[1], "file": rel_posix, "line": stripped_code.count("\n", 0, hm.start()) + 1, "has_local_or_router_auth": has_auth})
    return next_endpoints
