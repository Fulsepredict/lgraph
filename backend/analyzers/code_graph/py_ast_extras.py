"""
Листовые примитивы Python AST, фильтр FastAPI DI (`Depends`/`Security`),
извлечение токенов поиска (`UPPER_CASE`/`__all__`/роуты) и структурные хэши `File`.
Строго листовой модуль (stdlib + `tree_sitter` + `backend.core.models`) с безопасным `_named(node)`.
"""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from backend.core.models import (
    EdgeType, GraphEdgeRecord, GraphNodeRecord, NodeType,
    compute_text_hash, redact_inline_secrets,
)

MAX_SEARCH_TOKENS: int = 64
_FORWARD_REF_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
UPPER_CONST_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,}$")

# `BaseSettings` намеренно исключён: настройки приложения не являются API-контрактом клиента
_PY_CONTRACT_BASES: tuple[str, ...] = ("BaseModel", "SQLModel", "TypedDict")
_PY_IGNORED_TYPES: frozenset[str] = frozenset(
    "int str float bool bytes bytearray dict list set tuple frozenset object type None Any Optional "
    "Union Literal Annotated Sequence Mapping MutableMapping Iterable Iterator Callable Coroutine "
    "Awaitable Final ClassVar Self Generic TypeVar Protocol NamedTuple TypedDict BaseModel SQLModel "
    "BaseSettings Path UUID Decimal datetime date time timedelta Request Response BackgroundTasks "
    "Depends Query Body Header Cookie Form File UploadFile HTTPException WebSocket APIRouter FastAPI "
    "Exception BaseException AsyncSession Session HTTPAuthorizationCredentials OAuth2PasswordBearer".split()
)
_DI_PARAM_TYPES: frozenset[str] = frozenset({"typed_parameter", "typed_default_parameter", "default_parameter"})
_STRUCTURAL_SYMBOL_TYPES: frozenset[NodeType] = frozenset(
    {NodeType.FUNCTION, NodeType.CLASS, NodeType.DATA_CONTRACT, NodeType.TEST}
)


def _txt(node: Node | None, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace") if node else ""


def _named(node: Node | None) -> list[Node]:
    """Безопасный обход дочерних узлов в обход C-дефекта tree-sitter под Windows."""
    return [c for c in node.children if c.is_named] if (node is not None and node.child_count > 0) else []


def _dedupe(items: list[str], exclude: str = "") -> list[str]:
    seen: set[str] = set()
    return [x for x in items if x and x != exclude and not (x in seen or seen.add(x))]


def sanitize_search_tokens(raw_tokens: list[str], limit: int | None = MAX_SEARCH_TOKENS) -> list[str]:
    """Маскирует секреты, очищает, дедуплицирует и ограничивает список токенов поиска."""
    cleaned: list[str] = []
    for tok in raw_tokens:
        if s := str(tok).strip():
            safe = redact_inline_secrets(s)[0].strip()
            if safe:
                cleaned.append(safe)
    deduped = _dedupe(cleaned)
    return deduped[:limit] if limit is not None else deduped


def _collect_py_type_refs(root: Node | None, source_bytes: bytes, out: list[str]) -> None:
    if root is None:
        return
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "attribute":
            full = _txt(cur, source_bytes).strip()
            if full and full.rsplit(".", 1)[-1] not in _PY_IGNORED_TYPES and _FORWARD_REF_RE.match(full):
                out.append(full)
            continue
        if cur.type == "identifier":
            ident = _txt(cur, source_bytes).strip()
            if ident and ident not in _PY_IGNORED_TYPES:
                out.append(ident)
            continue
        if cur.type == "string":
            raw = _txt(cur, source_bytes).strip().strip("\"'")
            short = raw.rsplit(".", 1)[-1]
            if raw and short not in _PY_IGNORED_TYPES and _FORWARD_REF_RE.match(raw) and short[:1].isupper():
                out.append(raw)
            continue
        if sub := _named(cur):
            stack.extend(reversed(sub))


def _subtree_has_fastapi_di_call(root: Node | None, source_bytes: bytes) -> bool:
    if root is None:
        return False
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop()
        if cur.type == "call":
            fn_txt = _txt(cur.child_by_field_name("function"), source_bytes).strip()
            if fn_txt in ("Depends", "Security") or fn_txt.endswith((".Depends", ".Security")):
                return True
        if sub := _named(cur):
            stack.extend(reversed(sub))
    return False


def _is_annotated_wrapper(node: Node, source_bytes: bytes) -> bool:
    base = ""
    if node.type == "generic_type" and (kids := _named(node)):
        base = _txt(kids[0], source_bytes).strip()
    elif node.type == "subscript":
        base = _txt(node.child_by_field_name("value"), source_bytes).strip()
    return base == "Annotated" or base.endswith(".Annotated")


def is_fastapi_di_parameter(param_node: Node, source_bytes: bytes) -> bool:
    """Распознаёт DI-параметры FastAPI (`Depends`/`Security` в default или внутри `Annotated[...]`)."""
    if param_node.type not in _DI_PARAM_TYPES:
        return False
    if _subtree_has_fastapi_di_call(param_node.child_by_field_name("value"), source_bytes):
        return True
    type_node = param_node.child_by_field_name("type")
    if type_node is not None:
        stack: list[Node] = [type_node]
        while stack:
            cur = stack.pop()
            if _is_annotated_wrapper(cur, source_bytes):
                if _subtree_has_fastapi_di_call(cur, source_bytes):
                    return True
                continue
            if sub := _named(cur):
                stack.extend(reversed(sub))
    return False


def extract_python_fn_type_refs(fn_node: Node, source_bytes: bytes) -> list[str]:
    """Извлекает ссылки на типы из параметров (пропуская FastAPI DI) и типа возврата Python-функции."""
    refs: list[str] = []
    if (params_node := fn_node.child_by_field_name("parameters")) is not None:
        for param in _named(params_node):
            if not is_fastapi_di_parameter(param, source_bytes):
                _collect_py_type_refs(param.child_by_field_name("type"), source_bytes, refs)
    _collect_py_type_refs(fn_node.child_by_field_name("return_type"), source_bytes, refs)
    return _dedupe(refs)


def _extract_plain_string_literal(str_node: Node, source_bytes: bytes) -> str:
    named = _named(str_node)
    if any(c.type == "interpolation" for c in named):
        return ""
    parts = [_txt(c, source_bytes) for c in named if c.type == "string_content"]
    val = "".join(parts).strip() if parts else _txt(str_node, source_bytes).strip().strip("\"'")
    return val if (val and len(val) <= 120) else ""


def extract_python_module_search_tokens(
    root: Node, source_bytes: bytes, fastapi_routes: list[dict[str, Any]]
) -> list[str]:
    """Собирает `UPPER_CASE` константы, строки `__all__` и пути `fastapi_routes` (после `local_router_prefixes`)."""
    route_tokens = [p for rt in fastapi_routes if (p := str(rt.get("path") or "").strip())]
    const_and_all: list[str] = []
    for stmt in _named(root):
        if stmt.type != "expression_statement":
            continue
        kids = _named(stmt)
        assign = kids[0] if (kids and kids[0].type in ("assignment", "augmented_assignment")) else None
        while assign is not None and assign.type in ("assignment", "augmented_assignment"):
            left, right = assign.child_by_field_name("left"), assign.child_by_field_name("right")
            if left is not None and left.type == "identifier":
                name = _txt(left, source_bytes).strip()
                if UPPER_CONST_RE.match(name):
                    const_and_all.append(name)
                elif name == "__all__" and right is not None and right.type in ("list", "tuple", "set"):
                    for elem in _named(right):
                        if elem.type == "string" and (lit := _extract_plain_string_literal(elem, source_bytes)):
                            const_and_all.append(lit)
            assign = right if (right is not None and right.type == "assignment") else None

    combined = sanitize_search_tokens(const_and_all + route_tokens, limit=None)
    if len(combined) > MAX_SEARCH_TOKENS:
        return sanitize_search_tokens(route_tokens + const_and_all, limit=MAX_SEARCH_TOKENS)
    return combined


def compute_file_structural_hash(nodes_in_file: list[GraphNodeRecord], file_sha256: str) -> str:
    """
    Структурный хэш `File`: по отсортированным `(uri, signature_hash)` символов (правка тела не
    меняет штамп!), а для 0-символьных файлов — по `search_tokens` или `file_sha256[:16]`.
    """
    sym_pairs = sorted(
        (nd.uri, nd.signature_hash) for nd in nodes_in_file if nd.node_type in _STRUCTURAL_SYMBOL_TYPES
    )
    if sym_pairs:
        return compute_text_hash("\n".join(f"{uri}:{sig_hash}" for uri, sig_hash in sym_pairs))

    file_node = next((nd for nd in nodes_in_file if nd.node_type == NodeType.FILE), None)
    raw_tokens = file_node.meta.get("search_tokens") if (file_node and isinstance(file_node.meta, dict)) else None
    if isinstance(raw_tokens, (list, tuple)):
        if norm_toks := sorted({str(t).strip() for t in raw_tokens if str(t).strip()}):
            return compute_text_hash("\n".join(norm_toks))
    elif isinstance(raw_tokens, str) and raw_tokens.strip():
        return compute_text_hash(raw_tokens.strip())
    return file_sha256[:16] if file_sha256 else ""


def attach_route_search_tokens(
    all_nodes: list[GraphNodeRecord],
    bridge_edges: list[GraphEdgeRecord],
    server_endpoints: dict[tuple[str, str], list[str]] | None = None,
) -> None:
    """
    Привязывает смонтированные маршруты FastAPI (`METHOD /path` + `/path`, включая backend-only)
    к `func_uri` и `File`-узлу, а также `evidence` рёбер `BRIDGES_TO` к `src_uri` и `dst_uri`.
    """
    node_by_uri: dict[str, GraphNodeRecord] = {nd.uri: nd for nd in all_nodes}
    extras_by_uri: dict[str, list[str]] = {}

    for (method, route_mask), func_uris in (server_endpoints or {}).items():
        m_clean, r_clean = str(method or "").strip().upper(), str(route_mask or "").strip()
        if not r_clean:
            continue
        toks = [f"{m_clean} {r_clean}", r_clean] if m_clean else [r_clean]
        for func_uri in func_uris:
            if not func_uri:
                continue
            extras_by_uri.setdefault(func_uri, []).extend(toks)
            file_uri = func_uri.split("#", 1)[0]
            if file_uri and file_uri != func_uri:
                extras_by_uri.setdefault(file_uri, []).extend(toks)

    for edge in bridge_edges:
        if edge.edge_type != EdgeType.BRIDGES_TO or not (ev := str(edge.evidence or "").strip()):
            continue
        if edge.src_uri:
            extras_by_uri.setdefault(edge.src_uri, []).append(ev)
        if edge.dst_uri:
            extras_by_uri.setdefault(edge.dst_uri, []).append(ev)

    for uri, new_toks in extras_by_uri.items():
        node = node_by_uri.get(uri)
        if node is None:
            continue
        raw_existing = node.meta.get("search_tokens") if isinstance(node.meta, dict) else None
        existing = (
            [str(t) for t in raw_existing]
            if isinstance(raw_existing, (list, tuple))
            else ([raw_existing.strip()] if isinstance(raw_existing, str) and raw_existing.strip() else [])
        )
        merged = sanitize_search_tokens(existing + new_toks, limit=None)
        if len(merged) > MAX_SEARCH_TOKENS:
            merged = sanitize_search_tokens(new_toks + existing, limit=MAX_SEARCH_TOKENS)
        if merged:
            node.meta["search_tokens"] = merged
