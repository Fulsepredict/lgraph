"""
Высокоточные AST/схемные детекторы предпродовых аварий Волны 0 (`prod-fortress-auditor v2.1.0`, `0` токенов ИИ):
1. `async_blocking_calls` — синхронные блокирующие вызовы прямо в `async def` (вне `to_thread` / вложенных `def`).
2. `outbound_http_without_timeout` — модульные `requests.*` без `timeout=` и `requests`/`httpx` с `timeout=None`.
3. `db_schema_risks` — 32-битный `Integer` для Telegram ID (`> 2^31 - 1`) и `Float` для денежных колонок в ORM/SQL/Prisma.
4. `scan_python_sast_ast_sinks` — `timing_unsafe_secret_compare` (`==`/`!=` на секретах) и `insecure_random_for_secret`.
"""

from __future__ import annotations

import ast
import re
from typing import Any

from .models_and_paths import REDACTED_MARKER, redact_fortress_secrets

_HTTP_VERBS: frozenset[str] = frozenset({"get", "post", "put", "delete", "patch", "head", "options", "request"})
_SUBPROC_BLOCKING: frozenset[str] = frozenset({"run", "call", "check_call", "check_output"})
_TG_ID_COLS: frozenset[str] = frozenset(
    {"telegram_id", "tg_id", "tg_user_id", "telegram_user_id", "chat_id", "tg_chat_id", "from_user_id"}
)
_MONEY_COLS: frozenset[str] = frozenset(
    {"balance", "wallet_balance", "amount", "total_amount", "price", "unit_price", "total_price", "cost", "payout", "fee"}
)
_SQL_TG_32BIT_RE = re.compile(
    r"(?i)\b(telegram_id|tg_id|tg_user_id|telegram_user_id|chat_id|tg_chat_id|from_user_id)\s+(?:INT|INTEGER|SMALLINT|INT4)\b"
)
_SQL_MONEY_FLOAT_RE = re.compile(
    r"(?i)\b(balance|wallet_balance|amount|total_amount|price|unit_price|total_price|cost|payout|fee)\s+(?:FLOAT|FLOAT4|FLOAT8|REAL|DOUBLE(?:\s+PRECISION)?)\b"
)
_PRISMA_TG_32BIT_RE = re.compile(r"^\s*(telegram_id|tg_id|tg_user_id|chat_id)\s+Int\b")
_PRISMA_MONEY_FLOAT_RE = re.compile(r"^\s*(balance|wallet_balance|amount|total_amount|price|total_price|payout|fee)\s+Float\b")
_SECRET_COMPARE_NAME_RE = re.compile(
    r"(?i)^(?:[a-z0-9_]*_)?(?:webhook_secret|secret_token|x_telegram_bot_api_secret_token|bot_token|api_key|"
    r"api_secret|client_secret|signing_key|master_key|private_key|hmac_sig(?:nature)?|webhook_sig(?:nature)?|"
    r"expected_sig(?:nature)?|computed_sig(?:nature)?|header_sig(?:nature)?|x_hub_signature(?:_256)?|"
    r"auth_token|access_token|bearer_token)$"
)
_SAFE_COMPARE_META_SUFFIXES: tuple[str, ...] = (
    "_type", "_count", "_cnt", "_budget", "_version", "_len", "_size", "_header", "_name", "_path", "_file",
    "_dir", "_id", "_url", "_status", "_mode", "_kind", "_flag", "_ok", "_found", "_enabled", "digest", "hash", "sha256",
    "old_signature", "new_signature", "func_signature", "method_signature", "call_signature",
)
_RANDOM_FUNCS: frozenset[str] = frozenset({"randint", "randrange", "choice", "choices", "sample", "random", "getrandbits"})
_SECRET_TARGET_RE = re.compile(
    r"(?i)(?:^|_)(?:otp|otp_code|pin_code|verify_code|verification_code|reset_code|auth_code|"
    r"reset_token|session_token|csrf_token|auth_token|api_key|secret_key|salt)(?:$|_)"
)


def _chain_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _chain_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _bounded_ref(rel_posix: str, start_ln: int, end_ln: int, total_lines: int) -> list[Any]:
    s = max(1, min(start_ln, max(1, total_lines)))
    e = max(s, min(end_ln, max(1, total_lines), s + 20))
    return [rel_posix, s, e]


class _AsyncBodyBlockingVisitor(ast.NodeVisitor):
    """Обходит тело `async def`, НЕ спускаясь во вложенные `def`/`class`/`lambda` и вызовы `to_thread`."""

    def __init__(self, rel_posix: str, total_lines: int, out: list[dict[str, Any]]) -> None:
        self.rel_posix = rel_posix
        self.total_lines = total_lines
        self.out = out

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Call(self, node: ast.Call) -> None:
        cname = _chain_name(node.func)
        short = cname.split(".")[-1]
        if short in {"to_thread", "run_in_executor"}:
            return
        is_blocking = (
            cname == "time.sleep"
            or (cname.startswith("requests.") and short in _HTTP_VERBS)
            or cname in {"urllib.request.urlopen", "urlopen"}
            or (cname.startswith("subprocess.") and short in _SUBPROC_BLOCKING)
        )
        if is_blocking and len(self.out) < 20:
            end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
            self.out.append({"call": cname, "ref": _bounded_ref(self.rel_posix, node.lineno, end_ln, self.total_lines)})
        self.generic_visit(node)


def collect_python_code_risk_facts(
    rel_posix: str,
    source: str,
    total_lines: int,
    async_blocking: list[dict[str, Any]],
    http_no_timeout: list[dict[str, Any]],
    db_risks: list[dict[str, Any]],
) -> None:
    try:
        tree = ast.parse(source, filename=rel_posix)
    except (SyntaxError, ValueError, RecursionError):
        return

    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef):
            vis = _AsyncBodyBlockingVisitor(rel_posix, total_lines, async_blocking)
            for stmt in node.body:
                vis.visit(stmt)
        elif isinstance(node, ast.Call):
            cname = _chain_name(node.func)
            parts = cname.split(".")
            end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
            if len(parts) == 2 and parts[0] == "requests" and parts[1] in _HTTP_VERBS and len(http_no_timeout) < 20:
                has_unpack = any(kw.arg is None for kw in node.keywords)
                to_kw = next((kw.value for kw in node.keywords if kw.arg == "timeout"), None)
                if (to_kw is None and not has_unpack) or (isinstance(to_kw, ast.Constant) and to_kw.value is None):
                    http_no_timeout.append({"call": cname, "ref": _bounded_ref(rel_posix, node.lineno, end_ln, total_lines)})
            elif len(parts) == 2 and parts[0] == "httpx" and (parts[1] in _HTTP_VERBS or parts[1] in {"Client", "AsyncClient"}) and len(http_no_timeout) < 20:
                to_kw = next((kw.value for kw in node.keywords if kw.arg == "timeout"), None)
                if isinstance(to_kw, ast.Constant) and to_kw.value is None:
                    http_no_timeout.append({"call": f"{cname}(timeout=None)", "ref": _bounded_ref(rel_posix, node.lineno, end_ln, total_lines)})
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call) and len(db_risks) < 20:
            call_short = _chain_name(node.value.func).split(".")[-1]
            if call_short not in {"Column", "mapped_column"}:
                continue
            target = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else getattr(node, "target", None)
            col_name = target.id if isinstance(target, ast.Name) else ""
            if not col_name and node.value.args and isinstance(node.value.args[0], ast.Constant) and isinstance(node.value.args[0].value, str):
                col_name = node.value.args[0].value
            col_low = col_name.lower()
            type_names = {
                (_chain_name(a.func if isinstance(a, ast.Call) else a).split(".")[-1])
                for a in node.value.args
                if not isinstance(a, ast.Constant)
            }
            end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
            if col_low in _TG_ID_COLS and (type_names & {"Integer", "SmallInteger", "INT", "INTEGER"}):
                db_risks.append({"kind": "telegram_id_32bit_int", "column": col_name, "ref": _bounded_ref(rel_posix, node.lineno, end_ln, total_lines)})
            elif col_low in _MONEY_COLS and (type_names & {"Float", "REAL", "DOUBLE", "DOUBLE_PRECISION"}):
                db_risks.append({"kind": "float_money_column", "column": col_name, "ref": _bounded_ref(rel_posix, node.lineno, end_ln, total_lines)})


def collect_sql_or_prisma_schema_risks(rel_posix: str, lines: list[str], db_risks: list[dict[str, Any]]) -> None:
    low_name = rel_posix.lower()
    is_prisma = low_name.endswith("schema.prisma")
    is_sql = low_name.endswith(".sql")
    if not (is_prisma or is_sql):
        return
    total = len(lines)
    for idx, raw_ln in enumerate(lines, start=1):
        if len(db_risks) >= 20:
            break
        stripped = raw_ln.split("--", 1)[0].split("//", 1)[0].strip()
        if not stripped:
            continue
        if is_prisma:
            if m1 := _PRISMA_TG_32BIT_RE.match(stripped):
                db_risks.append({"kind": "telegram_id_32bit_int", "column": m1.group(1), "ref": _bounded_ref(rel_posix, idx, idx, total)})
            elif m2 := _PRISMA_MONEY_FLOAT_RE.match(stripped):
                db_risks.append({"kind": "float_money_column", "column": m2.group(1), "ref": _bounded_ref(rel_posix, idx, idx, total)})
        elif is_sql:
            if m1 := _SQL_TG_32BIT_RE.search(stripped):
                db_risks.append({"kind": "telegram_id_32bit_int", "column": m1.group(1), "ref": _bounded_ref(rel_posix, idx, idx, total)})
            elif m2 := _SQL_MONEY_FLOAT_RE.search(stripped):
                db_risks.append({"kind": "float_money_column", "column": m2.group(1), "ref": _bounded_ref(rel_posix, idx, idx, total)})


def _extract_secret_ident(expr: ast.AST) -> str:
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr in {"encode", "strip"}:
        expr = expr.func.value
    raw = _chain_name(expr).split(".")[-1]
    low = raw.lower()
    if not raw or low.endswith(_SAFE_COMPARE_META_SUFFIXES):
        return ""
    return raw if _SECRET_COMPARE_NAME_RE.fullmatch(low) else ""


def _is_trivial_non_secret_operand(expr: ast.AST) -> bool:
    if isinstance(expr, ast.Constant):
        if expr.value is None or isinstance(expr.value, (bool, int, float)):
            return True
        if isinstance(expr.value, (str, bytes)):
            s = expr.value.decode("utf-8", "ignore") if isinstance(expr.value, bytes) else expr.value
            st = s.strip().lower()
            return not st or REDACTED_MARKER.lower() in st or st.startswith(("change_me", "changeme", "replace_", "your_", "dummy", "test_"))
    return False


def scan_python_sast_ast_sinks(rel_posix: str, source: str, lines: list[str], out_sinks: list[dict[str, Any]]) -> None:
    """Добавляет в `dangerous_sinks` AST-находки `timing_unsafe_secret_compare` и `insecure_random_for_secret`."""
    try:
        tree = ast.parse(source, filename=rel_posix)
    except (SyntaxError, ValueError, RecursionError):
        return

    def _emit(kind: str, line_no: int) -> None:
        raw_ln = lines[line_no - 1] if 1 <= line_no <= len(lines) else ""
        red_ln = redact_fortress_secrets(raw_ln[:512])[0].strip()[:240]
        out_sinks.append({"kind": kind, "file": rel_posix, "line": line_no, "snippet_redacted": red_ln})

    def _has_insecure_random_call(expr: ast.AST | None) -> bool:
        if expr is None:
            return False
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call):
                cname = _chain_name(sub.func)
                parts = cname.split(".")
                if len(parts) == 2 and parts[0] == "random" and parts[1] in _RANDOM_FUNCS:
                    return True
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left, right = node.left, node.comparators[0]
            if not _is_trivial_non_secret_operand(left) and not _is_trivial_non_secret_operand(right):
                if _extract_secret_ident(left) or _extract_secret_ident(right):
                    _emit("timing_unsafe_secret_compare", node.lineno)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            t = node.targets[0] if isinstance(node, ast.Assign) and len(node.targets) == 1 else getattr(node, "target", None)
            t_name = _chain_name(t).split(".")[-1] if t is not None else ""
            if t_name and _SECRET_TARGET_RE.search(t_name) and _has_insecure_random_call(node.value):
                _emit("insecure_random_for_secret", node.lineno)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _SECRET_TARGET_RE.search(node.name):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Return) and _has_insecure_random_call(sub.value):
                    _emit("insecure_random_for_secret", sub.lineno)
