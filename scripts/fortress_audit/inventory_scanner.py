"""
Детерминированный сканер описи проекта Волны 0 (`inventory.json` `v2.1.0`):
SHA-256 манифест, HTTP/WebSocket-маршруты с гибридной 2-проходной AST-сшивкой auth (`FastAPI`/`APIRouter`/`Annotated`),
Next.js App Router, Telegram-хэндлеры, БД/миграции, инфраструктура и 13 чистых флагов стека.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from backend.core.config import MAX_SOURCE_FILE_BYTES, validate_safe_project_root

from . import COMPONENT_FLAG_KEYS, SCHEMA_VERSION, atomic_write_json_stdlib
from .ast_stack_detector import (
    SymbolAuthRecord,
    call_chain_name,
    collect_py_ast_stack_signals,
    expr_has_resolved_auth,
    func_has_resolved_auth,
    register_py_auth_symbols,
    resolve_auth_symbol_table,
)
from .manifest_js_detector import collect_manifest_or_frontend_signals, strip_js_comments
from .models_and_paths import (
    init_safe_run_dir,
    is_likely_binary_file,
    is_test_or_fixture_path,
    normalize_http_endpoint_key,
)
from .repo_manifest import (
    REPO_MANIFEST_FILENAME,
    compute_manifest_from_files,
    iter_audited_repo_files,
    write_repo_manifest_artifact,
)

_HTTP_METHODS: frozenset[str] = frozenset({"get", "post", "put", "delete", "patch", "options", "head"})
_JS_ROUTE_RE = re.compile(r"""\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*['"`](/[^'"`\s]*)['"`]([^)\n]*)""", re.I)
_TG_ATTRS: frozenset[str] = frozenset(
    {"message", "callback_query", "inline_query", "pre_checkout_query", "shipping_query", "my_chat_member", "chat_member", "edited_message", "message_handler", "callback_query_handler"}
)
_INFRA_NAMES: frozenset[str] = frozenset(
    {"dockerfile", ".dockerignore", "caddyfile", "alembic.ini", "pyproject.toml", "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "pipfile.lock", "lgraph.yaml", "procfile"}
)


@dataclass(slots=True)
class _PyAstCollector:
    auth_records: dict[tuple[str, str], SymbolAuthRecord] = field(default_factory=dict)
    routers: dict[tuple[str, str], tuple[str, str, ast.AST | None]] = field(default_factory=dict)
    imports: dict[tuple[str, str], tuple[str, str]] = field(default_factory=dict)
    includes: list[tuple[str, str, str, str, ast.AST | None]] = field(default_factory=list)
    routes: list[tuple[str, int, str, tuple[str, ...], str, ast.FunctionDef | ast.AsyncFunctionDef, ast.Call]] = field(default_factory=list)
    ws_routes: list[tuple[str, int, str, str, ast.FunctionDef | ast.AsyncFunctionDef, ast.Call]] = field(default_factory=list)
    tg_handlers: list[dict[str, Any]] = field(default_factory=list)


def _const_str(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _kw_val(call: ast.Call, name: str) -> ast.AST | None:
    return next((kw.value for kw in call.keywords if kw.arg == name), None)


def _scan_python_ast(rel_posix: str, source: str, col: _PyAstCollector, add_ev: Any, orm_drivers: set[str]) -> None:
    try:
        tree = ast.parse(source, filename=rel_posix)
    except (SyntaxError, ValueError, RecursionError):
        return
    register_py_auth_symbols(rel_posix, tree, col.auth_records)
    collect_py_ast_stack_signals(rel_posix, tree, add_ev, orm_drivers)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            mod_path = node.module.replace(".", "/")
            for alias in node.names:
                col.imports[(rel_posix, alias.asname or alias.name)] = (mod_path, alias.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else getattr(node, "target", None)
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Call):
                cname = call_chain_name(node.value.func).split(".")[-1]
                if cname in {"FastAPI", "APIRouter"}:
                    col.routers[(rel_posix, target.id)] = (cname, _const_str(_kw_val(node.value, "prefix")), _kw_val(node.value, "dependencies"))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "include_router":
                owner, child = call_chain_name(node.func.value), (call_chain_name(node.args[0]) if node.args else "")
                if owner and child:
                    col.includes.append((rel_posix, owner, child, _const_str(_kw_val(node, "prefix")), _kw_val(node, "dependencies")))
            elif node.func.attr == "register" and isinstance(node.func.value, ast.Attribute) and node.func.value.attr in _TG_ATTRS:
                h_name = call_chain_name(node.args[0]) if node.args else "registered_handler"
                col.tg_handlers.append({"kind": node.func.value.attr, "handler": h_name, "file": rel_posix, "line": node.lineno})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                owner, attr = call_chain_name(dec.func.value), dec.func.attr
                if attr in _TG_ATTRS:
                    col.tg_handlers.append({"kind": attr, "handler": node.name, "file": rel_posix, "line": node.lineno})
                    continue
                if attr in {"websocket", "websocket_route"} and owner:
                    ws_sub = _const_str(dec.args[0]) if dec.args else (_const_str(_kw_val(dec, "path")) or "/")
                    col.ws_routes.append((rel_posix, node.lineno, owner, ws_sub, node, dec))
                    continue
                methods: tuple[str, ...] = ()
                if attr in _HTTP_METHODS:
                    methods = (attr.upper(),)
                elif attr in {"api_route", "route"}:
                    m_kw = _kw_val(dec, "methods")
                    methods = tuple(s.upper() for el in m_kw.elts if (s := _const_str(el))) if isinstance(m_kw, (ast.List, ast.Tuple)) else ("GET",)
                if methods and owner:
                    subpath = _const_str(dec.args[0]) if dec.args else (_const_str(_kw_val(dec, "path")) or "/")
                    col.routes.append((rel_posix, node.lineno, owner, methods, subpath, node, dec))


def _resolve_child_router_key(p_file: str, child_expr: str, col: _PyAstCollector) -> tuple[str, str] | None:
    if (p_file, child_expr) in col.routers:
        return (p_file, child_expr)
    parts = child_expr.split(".")
    imp = col.imports.get((p_file, parts[0]))
    if imp is not None:
        mod_hint, sym = imp
        t_var = parts[1] if len(parts) > 1 else sym
        suffixes = (f"{mod_hint}/{sym}.py", f"{mod_hint}.py", f"{mod_hint}/__init__.py")
        for r_key in col.routers:
            if r_key[1] == t_var and any(r_key[0].endswith(s) for s in suffixes):
                return r_key
    return next((rk for rk in col.routers if rk[1] == parts[-1]), None)


def _join_prefixes(*segments: str) -> str:
    parts = [p for seg in segments for p in seg.strip().split("/") if p]
    return "/" + "/".join(parts) if parts else "/"


def _materialize_python_endpoints(col: _PyAstCollector) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    auth_set = resolve_auth_symbol_table(col.auth_records, col.imports)
    router_resolved: dict[tuple[str, str], tuple[str, str, bool]] = {
        rk: (cname, pref, expr_has_resolved_auth(dep_ast, rk[0], auth_set, col.auth_records, col.imports))
        for rk, (cname, pref, dep_ast) in col.routers.items()
    }
    parent_edges: dict[tuple[str, str], list[tuple[tuple[str, str], str, bool]]] = {}
    for p_file, p_var, c_expr, inc_pref, inc_dep_ast in col.includes:
        c_key = _resolve_child_router_key(p_file, c_expr, col)
        p_key = _resolve_child_router_key(p_file, p_var, col) or (p_file, p_var)
        if c_key is not None and c_key != p_key:
            inc_auth = expr_has_resolved_auth(inc_dep_ast, p_file, auth_set, col.auth_records, col.imports)
            parent_edges.setdefault(c_key, []).append((p_key, inc_pref, inc_auth))

    f_apps = [info for info in router_resolved.values() if info[0] == "FastAPI"]
    global_app_auth = len(f_apps) == 1 and f_apps[0][2]

    def _resolve_router_chains(r_key: tuple[str, str], visited: set[tuple[str, str]]) -> list[tuple[str, bool]]:
        r_info = router_resolved.get(r_key)
        own_pref = r_info[1] if r_info else ""
        own_auth = (r_info[2] if r_info else False) or (global_app_auth if (r_info and r_info[0] == "FastAPI") else False)
        in_edges = [edge for edge in parent_edges.get(r_key, []) if edge[0] not in visited]
        if not in_edges:
            return [(own_pref, own_auth)]
        chains: list[tuple[str, bool]] = []
        next_visited = visited | {r_key}
        for p_key, inc_pref, inc_auth in in_edges:
            for p_full_pref, p_full_auth in _resolve_router_chains(p_key, next_visited):
                chains.append((_join_prefixes(p_full_pref, inc_pref, own_pref), bool(p_full_auth or inc_auth or own_auth)))
        return chains

    endpoints: list[dict[str, Any]] = []
    for r_file, line_no, owner, methods, subpath, fn_node, dec_call in col.routes:
        loc_auth = func_has_resolved_auth(fn_node, dec_call, r_file, auth_set, col.auth_records, col.imports)
        owner_key = _resolve_child_router_key(r_file, owner, col) or (r_file, owner)
        for router_pref, router_auth in _resolve_router_chains(owner_key, {owner_key}):
            full_path = _join_prefixes(router_pref, subpath)
            for method in methods:
                key = normalize_http_endpoint_key(method, full_path)
                endpoints.append({"key": key, "method": method, "path": key.split(" ", 1)[1], "file": r_file, "line": line_no, "has_local_or_router_auth": bool(loc_auth or router_auth)})

    ws_endpoints: list[dict[str, Any]] = []
    for r_file, line_no, owner, subpath, fn_node, dec_call in col.ws_routes:
        loc_auth = func_has_resolved_auth(fn_node, dec_call, r_file, auth_set, col.auth_records, col.imports)
        owner_key = _resolve_child_router_key(r_file, owner, col) or (r_file, owner)
        for router_pref, router_auth in _resolve_router_chains(owner_key, {owner_key}):
            ws_key = normalize_http_endpoint_key("WS", _join_prefixes(router_pref, subpath))
            ws_endpoints.append({"key": ws_key, "path": ws_key.split(" ", 1)[1], "file": r_file, "line": line_no, "has_local_or_router_auth": bool(loc_auth or router_auth)})
    return endpoints, ws_endpoints


def run_inventory_scan(raw_project_root: str | Path, raw_run_dir: str | Path) -> dict[str, Any]:
    """Выполняет опись проекта Волны 0 и сохраняет компактный `inventory.json` + полный `repo_manifest.json`."""
    project_root = validate_safe_project_root(raw_project_root)
    run_dir = init_safe_run_dir(raw_run_dir, project_root)
    collection_mode, audited_files = iter_audited_repo_files(project_root, excluded_run_dir=run_dir)
    manifest = compute_manifest_from_files(audited_files)
    manifest_digest = write_repo_manifest_artifact(run_dir, project_root, collection_mode, manifest)
    col = _PyAstCollector()
    js_endpoints: list[dict[str, Any]] = []
    infra_files, model_files, migration_files = [], [], []
    orm_drivers: set[str] = set()
    comp_evidence: dict[str, list[str]] = {k: [] for k in COMPONENT_FLAG_KEYS}

    def _add_ev(flag: str, rel: str) -> None:
        if rel not in comp_evidence[flag] and len(comp_evidence[flag]) < 12:
            comp_evidence[flag].append(rel)

    for rel_posix, fpath in audited_files:
        if is_test_or_fixture_path(rel_posix):
            continue
        low_name, low_rel, sfx = fpath.name.lower(), rel_posix.lower(), fpath.suffix.lower()
        if low_name in _INFRA_NAMES or low_name.startswith(("dockerfile", "docker-compose", "requirements", "nginx")) or low_name.endswith((".service", ".tf")) or low_rel.startswith(".github/workflows/"):
            infra_files.append(rel_posix)
        if low_name.startswith(("dockerfile", "docker-compose")) or low_name == ".dockerignore":
            _add_ev("has_docker", rel_posix)
        if sfx in {".tsx", ".jsx", ".vue", ".svelte"} or low_name in {"index.html", "vite.config.ts", "vite.config.js", "next.config.js", "next.config.mjs"}:
            _add_ev("has_frontend", rel_posix)
        if sfx == ".graphql":
            _add_ev("has_graphql", rel_posix)
        if sfx == ".proto":
            _add_ev("has_grpc", rel_posix)
        if "migrations/" in low_rel or "alembic/versions/" in low_rel:
            migration_files.append(rel_posix)
        elif sfx == ".sql" or low_name in {"models.py", "schema.py", "schema.prisma"}:
            model_files.append(rel_posix)

        try:
            if fpath.stat().st_size > MAX_SOURCE_FILE_BYTES:
                continue
            raw_bytes = fpath.read_bytes()
        except OSError:
            continue
        if is_likely_binary_file(fpath, raw_bytes):
            continue
        text = raw_bytes.decode("utf-8", errors="replace")
        if sfx == ".py":
            _scan_python_ast(rel_posix, text, col, _add_ev, orm_drivers)
        else:
            js_endpoints.extend(collect_manifest_or_frontend_signals(rel_posix, low_name, sfx, text, _add_ev, orm_drivers))
            if sfx in {".js", ".ts", ".mjs", ".cjs"}:
                clean_js = strip_js_comments(text)
                for m in _JS_ROUTE_RE.finditer(clean_js):
                    key = normalize_http_endpoint_key(m.group(1).upper(), m.group(2))
                    js_endpoints.append({
                        "key": key, "method": m.group(1).upper(), "path": key.split(" ", 1)[1],
                        "file": rel_posix, "line": clean_js.count("\n", 0, m.start()) + 1,
                        "has_local_or_router_auth": bool(re.search(r"\b(?:auth|guard|jwt|protect|verify|require)\w*", m.group(3), re.I)),
                    })

    py_endpoints, ws_endpoints = _materialize_python_endpoints(col)
    all_endpoints = sorted(py_endpoints + js_endpoints, key=lambda e: (e["key"], e["file"], e["line"]))
    sorted_ws = sorted(ws_endpoints, key=lambda e: (e["key"], e["file"], e["line"]))
    if all_endpoints:
        _add_ev("has_http_endpoints", all_endpoints[0]["file"])
    if sorted_ws:
        _add_ev("has_websockets", sorted_ws[0]["file"])
    if col.tg_handlers:
        _add_ev("has_telegram_bot", col.tg_handlers[0]["file"])

    disk_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_root": str(project_root),
        "manifest_collection_mode": collection_mode,
        "repo_manifest_file": REPO_MANIFEST_FILENAME,
        "repo_manifest_files_count": len(manifest),
        "repo_manifest_digest_sha256": manifest_digest,
        "http_endpoints": all_endpoints,
        "http_endpoints_without_local_auth": sorted({ep["key"] for ep in all_endpoints if not ep["has_local_or_router_auth"]}),
        "websocket_endpoints": sorted_ws,
        "telegram_handlers": sorted(col.tg_handlers, key=lambda h: (h["file"], h["line"], h["handler"])),
        "db_and_migrations": {"models_or_sql_files": sorted(model_files), "migration_files": sorted(migration_files), "orm_or_drivers": sorted(orm_drivers)},
        "infra_files": sorted(infra_files),
        "component_flags": {k: bool(comp_evidence[k]) for k in COMPONENT_FLAG_KEYS},
        "component_evidence": comp_evidence,
    }
    atomic_write_json_stdlib(run_dir / "inventory.json", disk_payload)
    return {**disk_payload, "repo_manifest_sha256": manifest}
