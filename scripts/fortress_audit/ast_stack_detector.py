"""
Точный Python AST-детектор стека и гибридный 2-проходный резолвер авторизации FastAPI (`v2.1.0`).

Инварианты точности:
1. В Python признаки стека и драйверов БД извлекаются из `ast.parse` (импорты, аннотации, вызовы), без шума docstrings.
2. Гибридный 2-проходный резолвер `Depends(...)` отсекает сервисные зависимости (`Depends(get_order_service)`),
   разворачивает фабричные/инлайновые вызовы (`Depends(HTTPBearer())`, `Depends(require_role("admin"))`),
   межфайлово трассирует `Annotated[T, Depends(...)]` и совместим со стабами `verify_token`/`auth`.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Any

_NON_AUTH_DEPS: frozenset[str] = frozenset(
    {
        "get_db", "get_async_db", "get_session", "get_async_session", "db_session", "get_settings",
        "get_config", "get_redis", "get_logger", "get_http_client", "get_uow", "unit_of_work",
        "get_cache", "get_pagination", "pagination",
    }
)
_NON_AUTH_SUFFIXES: tuple[str, ...] = (
    "_service", "_svc", "_repo", "_repository", "_uow", "_db", "_session", "_settings", "_config",
    "_client", "_cache", "_redis", "_logger", "_store", "_pagination", "_usecase", "_use_case",
    "_interactor", "_limiter", "_rate_limiter", "_engine", "_pool",
)
_AUTH_DEC_HINTS: tuple[str, ...] = ("login_required", "require_auth", "requires_auth", "admin_required", "jwt_required")
_AUTH_NAME_RE = re.compile(
    r"(?i)(?:^|[_])(?:auth|authenticate|authorize|jwt|token|bearer|oauth|oauth2|api[_]?key|apikey|"
    r"current[_]?(?:user|admin|account|member|tenant|principal)|active[_]?user|superuser|admin|"
    r"permission|permissions|perm|role|roles|login|guard|csrf|hmac|webhook[_]?secret|init[_]?data)(?:$|[_0-9])"
)
_AUTH_PRIMITIVES: frozenset[str] = frozenset(
    {
        "Security", "HTTPBearer", "HTTPBasic", "HTTPDigest", "HTTPAuthorizationCredentials",
        "HTTPBasicCredentials", "OAuth2PasswordBearer", "OAuth2AuthorizationCodeBearer",
        "APIKeyHeader", "APIKeyQuery", "APIKeyCookie", "compare_digest",
    }
)
PY_DRIVERS: frozenset[str] = frozenset(
    {"sqlalchemy", "asyncpg", "aiosqlite", "sqlite3", "psycopg", "psycopg2", "tortoise", "prisma", "redis", "alembic"}
)
PY_IMPORT_FLAGS: dict[str, str] = {
    "fastapi": "has_http_endpoints", "starlette": "has_http_endpoints", "flask": "has_http_endpoints",
    "litestar": "has_http_endpoints", "aiohttp": "has_http_endpoints", "aiogram": "has_telegram_bot",
    "telebot": "has_telegram_bot", "pyrogram": "has_telegram_bot", "telethon": "has_telegram_bot",
    "telegram": "has_telegram_bot", "stripe": "has_payments", "yookassa": "has_payments",
    "aiocryptopay": "has_payments", "cryptopay": "has_payments", "openai": "has_llm_ai",
    "anthropic": "has_llm_ai", "genai": "has_llm_ai", "google.genai": "has_llm_ai",
    "google.generativeai": "has_llm_ai", "langchain": "has_llm_ai", "langchain_core": "has_llm_ai",
    "litellm": "has_llm_ai", "tiktoken": "has_llm_ai", "strawberry": "has_graphql",
    "ariadne": "has_graphql", "graphene": "has_graphql", "grpc": "has_grpc", "grpcio": "has_grpc",
    "aiosmtplib": "has_email_smtp", "smtplib": "has_email_smtp", "fastapi_mail": "has_email_smtp",
    "websockets": "has_websockets", "socketio": "has_websockets",
}


@dataclass(slots=True)
class SymbolAuthRecord:
    has_structural_auth: bool = False
    is_type_alias: bool = False
    dep_targets: list[str] = field(default_factory=list)


def call_chain_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = call_chain_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _dep_target_expr(arg0: ast.AST) -> str:
    return call_chain_name(arg0.func if isinstance(arg0, ast.Call) else arg0)


def _ast_has_structural_auth(node: ast.AST) -> tuple[bool, list[str]]:
    structural, deps = False, []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            cname = call_chain_name(sub.func)
            short = cname.split(".")[-1]
            if short in _AUTH_PRIMITIVES or cname in {"jwt.decode", "jose.jwt.decode"}:
                structural = True
            elif short == "Depends" and sub.args and (dt := _dep_target_expr(sub.args[0])):
                if dt.split(".")[-1] in _AUTH_PRIMITIVES:
                    structural = True
                else:
                    deps.append(dt)
            elif short == "HTTPException":
                for arg_n in [*sub.args[:1], *(kw.value for kw in sub.keywords if kw.arg == "status_code")]:
                    if (isinstance(arg_n, ast.Constant) and arg_n.value in (401, 403)) or any(c in call_chain_name(arg_n) for c in ("401", "403")):
                        structural = True
        elif isinstance(sub, ast.Name) and sub.id in _AUTH_PRIMITIVES:
            structural = True
    return structural, deps


def register_py_auth_symbols(rel_posix: str, tree: ast.AST, records: dict[tuple[str, str], SymbolAuthRecord]) -> None:
    for node in getattr(tree, "body", []):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            st, deps = _ast_has_structural_auth(node)
            records[(rel_posix, node.name)] = SymbolAuthRecord(has_structural_auth=st, is_type_alias=False, dep_targets=deps)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            t_node = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else getattr(node, "target", None)
            if isinstance(t_node, ast.Name):
                st, deps = _ast_has_structural_auth(node.value)
                if st or deps:
                    records[(rel_posix, t_node.id)] = SymbolAuthRecord(has_structural_auth=st, is_type_alias=True, dep_targets=deps)
        elif hasattr(ast, "TypeAlias") and isinstance(node, ast.TypeAlias) and (t_name := getattr(node.name, "id", "")):
            st, deps = _ast_has_structural_auth(node.value)
            if st or deps:
                records[(rel_posix, t_name)] = SymbolAuthRecord(has_structural_auth=st, is_type_alias=True, dep_targets=deps)


def _is_non_auth_service_name(short_low: str) -> bool:
    return short_low in _NON_AUTH_DEPS or short_low.endswith(_NON_AUTH_SUFFIXES)


def _resolve_record_keys(
    src_file: str, expr: str, records: dict[tuple[str, str], SymbolAuthRecord], imports: dict[tuple[str, str], tuple[str, str]]
) -> list[tuple[str, str]]:
    if not expr:
        return []
    short = expr.split(".")[-1]
    if (src_file, short) in records and "." not in expr:
        return [(src_file, short)]
    imp = imports.get((src_file, expr.split(".")[0]))
    if imp is not None:
        mod_hint, orig_sym = imp
        t_sym = short if "." in expr else orig_sym
        suffixes = (f"{mod_hint}/{orig_sym}.py", f"{mod_hint}.py", f"{mod_hint}/__init__.py")
        found = [(rf, rs) for (rf, rs) in records if rs == t_sym and any(rf.endswith(s) for s in suffixes)]
        if found:
            return found
    return [(rf, rs) for (rf, rs) in records if rs == short]


def resolve_auth_symbol_table(
    records: dict[tuple[str, str], SymbolAuthRecord], imports: dict[tuple[str, str], tuple[str, str]]
) -> set[tuple[str, str]]:
    """Двухпроходное замыкание auth-символов (`Security`, `401/403`, транзитивные `Depends` и `Annotated`-алиасы)."""
    auth_set: set[tuple[str, str]] = set()
    for (f_rel, sym), rec in records.items():
        low = sym.lower()
        if rec.has_structural_auth or (not rec.is_type_alias and not _is_non_auth_service_name(low) and bool(_AUTH_NAME_RE.search(low))):
            auth_set.add((f_rel, sym))

    def _target_is_auth(src_file: str, expr: str) -> bool:
        keys = _resolve_record_keys(src_file, expr, records, imports)
        if keys:
            return any(k in auth_set for k in keys)
        low = expr.split(".")[-1].lower()
        return not _is_non_auth_service_name(low) and bool(_AUTH_NAME_RE.search(low))

    for _ in range(4):
        added = False
        for key, rec in records.items():
            if key not in auth_set and any(_target_is_auth(key[0], dt) for dt in rec.dep_targets):
                auth_set.add(key)
                added = True
        if not added:
            break
    return auth_set


def expr_has_resolved_auth(
    node: ast.AST | None, src_file: str, auth_set: set[tuple[str, str]],
    records: dict[tuple[str, str], SymbolAuthRecord], imports: dict[tuple[str, str], tuple[str, str]],
) -> bool:
    if node is None:
        return False
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            short = call_chain_name(sub.func).split(".")[-1]
            if short in _AUTH_PRIMITIVES:
                return True
            if short == "Depends" and sub.args:
                expr = _dep_target_expr(sub.args[0])
                if expr.split(".")[-1] in _AUTH_PRIMITIVES:
                    return True
                keys = _resolve_record_keys(src_file, expr, records, imports)
                if keys and any(k in auth_set for k in keys):
                    return True
                if not keys:
                    low = expr.split(".")[-1].lower()
                    if low and not _is_non_auth_service_name(low) and _AUTH_NAME_RE.search(low):
                        return True
        elif isinstance(sub, (ast.Name, ast.Attribute)):
            keys = _resolve_record_keys(src_file, call_chain_name(sub), records, imports)
            if any(k in auth_set and records[k].is_type_alias for k in keys):
                return True
    return False


def func_has_resolved_auth(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, dec_call: ast.Call, src_file: str,
    auth_set: set[tuple[str, str]], records: dict[tuple[str, str], SymbolAuthRecord],
    imports: dict[tuple[str, str], tuple[str, str]],
) -> bool:
    dep_kw = next((kw.value for kw in dec_call.keywords if kw.arg == "dependencies"), None)
    if expr_has_resolved_auth(dep_kw, src_file, auth_set, records, imports):
        return True
    if any(any(h in call_chain_name(d.func if isinstance(d, ast.Call) else d).lower() for h in _AUTH_DEC_HINTS) for d in fn_node.decorator_list):
        return True
    all_args = [*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs]
    if any(expr_has_resolved_auth(a.annotation, src_file, auth_set, records, imports) for a in all_args):
        return True
    defaults = [*fn_node.args.defaults, *(x for x in fn_node.args.kw_defaults if x is not None)]
    return any(expr_has_resolved_auth(d, src_file, auth_set, records, imports) for d in defaults)


def collect_py_ast_stack_signals(rel_posix: str, tree: ast.AST, add_ev: Any, orm_drivers: set[str]) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                low, root = alias.name.lower(), alias.name.split(".")[0].lower()
                if low in PY_IMPORT_FLAGS or root in PY_IMPORT_FLAGS:
                    add_ev(PY_IMPORT_FLAGS.get(low) or PY_IMPORT_FLAGS[root], rel_posix)
                if root in PY_DRIVERS:
                    orm_drivers.add("psycopg" if root == "psycopg2" else root)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mod_low, root = node.module.lower(), node.module.lower().split(".")[0]
            for cand in (mod_low, root):
                if cand in PY_IMPORT_FLAGS:
                    add_ev(PY_IMPORT_FLAGS[cand], rel_posix)
            if root in PY_DRIVERS:
                orm_drivers.add("psycopg" if root == "psycopg2" else root)
            for alias in node.names:
                if alias.name == "UploadFile":
                    add_ev("has_file_uploads", rel_posix)
                elif alias.name == "WebSocket":
                    add_ev("has_websockets", rel_posix)
                elif alias.name in {"WebAppInfo", "safe_parse_webapp_init_data", "check_webapp_signature"}:
                    add_ev("has_miniapp", rel_posix)
                elif alias.name in {"LabeledPrice", "PreCheckoutQuery", "SuccessfulPayment"}:
                    add_ev("has_payments", rel_posix)
        elif isinstance(node, ast.Call):
            short = call_chain_name(node.func).split(".")[-1]
            if short in {"start_polling", "run_polling", "infinity_polling", "polling"}:
                add_ev("has_telegram_bot", rel_posix)
            elif short in {"send_invoice", "create_invoice_link", "LabeledPrice"}:
                add_ev("has_payments", rel_posix)
            elif short == "WebAppInfo":
                add_ev("has_miniapp", rel_posix)
        elif isinstance(node, ast.arg) and node.arg in {"tenant_id", "organization_id"}:
            add_ev("has_multitenancy", rel_posix)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            t = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else getattr(node, "target", None)
            if isinstance(t, ast.Name) and t.id in {"tenant_id", "organization_id"}:
                add_ev("has_multitenancy", rel_posix)
