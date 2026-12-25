r"""
Идемпотентная и симметричная маскировка секретов и PEM-ключей (`prod-fortress-auditor v2.0.0`).

Инвариант однострочности (`[ \t]` вместо `\s`):
В регулярных выражениях Bearer, CLI-флагов и присваиваний используются только горизонтальные пробелы `[ \t]`
без пересечения `\r\n`, что гарантирует `100%` симметрию между построчным `static_security_scan`
и многострочной валидацией/гидратацией цитат в `shard_hydrator` и `evidence_rules`.
"""

from __future__ import annotations

import re
from typing import Callable

REDACTED_MARKER: str = "<REDACTED_SECRET>"

_URI_PASSWORD_RE = re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]*://[^/\s:@'\"<>]*:)([^/\s@'\"<>]+)(@)")
_TG_BOT_URL_TOKEN_RE = re.compile(r"(?i)(\bbot)(\d{8,11}:[A-Za-z0-9_\-]{32,})\b")
_BEARER_TOKEN_RE = re.compile(r"(?i)(\bBearer[ \t]+)(?![{$'\"])([A-Za-z0-9._~+/=\-]{8,})")
_CLI_SECRET_FLAG_RE = re.compile(
    r"""(?i)(--(?:requirepass|password|passwd|api-key|apikey|secret|token)(?:=|[ \t]+))(?:"((?:\\.|[^"\\\r\n]){4,})"|'((?:\\.|[^'\\\r\n]){4,})'|(?!\$)([^\s'"\\;,#|&<>]{4,}))"""
)
_ASSIGN_SECRET_RE = re.compile(
    r"""(?i)(\b(?:[A-Za-z_][A-Za-z0-9_\-]*)?(?:PASS(?:WORD|WD)?|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|AUTH[_-]?KEY|ACCESS[_-]?KEY|CLIENT[_-]?SECRET|SIGNING[_-]?KEY|WEBHOOK[_-]?SECRET|PEPPER|MASTER[_-]?KEY)[A-Za-z0-9_\-]*['"]?[ \t]*[:=][ \t]*)(?!['" \t]*[A-Za-z][A-Za-z0-9+.\-]*://)(?:"((?:\\.|[^"\\\r\n]){4,})"|'((?:\\.|[^'\\\r\n]){4,})'|([^\s'"\\#,;)}\]]{4,}))"""
)
PEM_BLOCK_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_EXTRA_STANDALONE_TOKENS_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|"
    r"gh[pousr]_[A-Za-z0-9]{24,}|AKIA[0-9A-Z]{16}|\d{8,11}:[A-Za-z0-9_\-]{32,}|"
    r"AIza[0-9A-Za-z_\-]{35}|xox[baprs]-[A-Za-z0-9\-]{16,}|glpat-[A-Za-z0-9_\-]{20,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
)
_NON_SECRET_BAREWORDS: frozenset[str] = frozenset(
    {
        "none", "null", "true", "false", "undefined", "str", "string", "number", "boolean", "int", "float",
        "bool", "bytes", "any", "object", "never", "optional", "secretstr", "changeme", "placeholder",
        "example", "dummy", "todo", "redacted", "unknown", "yes", "no", "enabled", "disabled",
        "prohibit-password", "without-password", "forced-commands-only",
    }
)
_PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "your_", "your-", "example_", "change_me", "changeme", "replace_me", "replace_with",
    "insert_", "set_your_", "put_your_", "<your", "todo_", "dummy_", "test_only_", "***", "xxx",
)
_SAFE_CODE_ATTR_RE = re.compile(r"^(?!eyJ)[a-z_][A-Za-z0-9_]{0,31}(?:\.[A-Za-z_][A-Za-z0-9_]{0,31})+$")
_PURE_CODE_KWARG_VAR_RE = re.compile(r"^(?!(?:sk|rk|pk|gh[pousr]|xox[baprs]|glpat)[_\-])[a-z_][A-Za-z_]{0,39}$")
_CAMEL_OR_SNAKE_DICT_VAR_RE = re.compile(
    r"^(?!(?:sk|rk|pk|gh[pousr]|xox[baprs]|glpat|AIza|eyJ))(?=[a-z_][A-Za-z_]{0,39}$)(?:.*_.*|.*[a-z][A-Z].*)$"
)
_PREFIX_KEY_SEP_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_\-]*)['\"]?[ \t]*([:=])[ \t]*$")
_NON_SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:^(?:has|is|can|should)[_-]|"
    r"^(?:(?:js|es|acorn|marked)[_-]tokens|tiktoken|tokenizer|tokenize)$|"
    r"(?:max|min|total|num|input|output|prompt|completion|cached|cache_read|estimated|thinking|context)[_-]tokens$|"
    r"(?:[_-](?:count|cnt|total|budget|found|enabled|disabled|ok|passed|status|version|ttl|max|min|len|size|limit|flag|path|file|dir|name|type|kind|mode|label|title|header)|^passed|^bypass)$)"
)
_SEMVER_VAL_RE = re.compile(r"^[~^<>=\s]*\d+\.\d+\.\d+(?:[-+][0-9A-Za-z._\-]+)?$")
_PURE_CYRILLIC_WORD_RE = re.compile(r"^[А-Яа-яЁё]{4,}$")
_CYRILLIC_WORD_RE = re.compile(r"[А-Яа-яЁё]{3,}")
_FORBIDDEN_IN_PROSE_LABEL_RE = re.compile(r"(?:[\d_!@#$%^&*+=~?<>|\\/\[\]{}]|\S{16,})")


def _apply_step_to_unredacted(text: str, step_fn: Callable[[str], tuple[str, bool]]) -> tuple[str, bool]:
    out_parts, changed = [], False
    for part in text.split(REDACTED_MARKER):
        if not part:
            out_parts.append("")
        else:
            updated, hit = step_fn(part)
            out_parts.append(updated)
            changed = changed or hit
    return REDACTED_MARKER.join(out_parts), changed


def _regex_sub_step(pattern: re.Pattern[str], repl: str) -> Callable[[str], tuple[str, bool]]:
    return lambda seg: (lambda ns, cnt: (ns, cnt > 0))(*pattern.subn(repl, seg))


def _extract_3branch_val(match: re.Match[str]) -> tuple[str, str, str]:
    if match.group(2) is not None:
        return match.group(1), '"', match.group(2)
    return (match.group(1), "'", match.group(3)) if match.group(3) is not None else (match.group(1), "", match.group(4) or "")


def _cli_secret_step(segment: str) -> tuple[str, bool]:
    changed = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal changed
        prefix, q_char, val = _extract_3branch_val(match)
        st = val.strip()
        if REDACTED_MARKER in val or st.startswith(("${", "$(")) or (st.startswith("<") and st.endswith(">")):
            return match.group(0)
        changed = True
        return f"{prefix}{q_char}{REDACTED_MARKER}{q_char}"

    return _CLI_SECRET_FLAG_RE.sub(_replace, segment), changed


def _assign_secret_step(segment: str) -> tuple[str, bool]:
    changed = False

    def _replace(match: re.Match[str]) -> str:
        nonlocal changed
        prefix, q_char, val = _extract_3branch_val(match)
        st, low = val.strip().strip("`"), val.strip().strip("`").lower()
        ks_match = _PREFIX_KEY_SEP_RE.search(prefix)
        key_ident = ks_match.group(1) if ks_match else ""
        sep_char = ks_match.group(2) if ks_match else ""
        if key_ident and _NON_SECRET_KEY_NAME_RE.search(key_ident):
            return match.group(0)

        line_start = segment.rfind("\n", 0, match.start()) + 1
        before_on_line = segment[line_start:match.start()].rstrip(" \t")
        same_line_after = segment[match.end():].split("\n", 1)[0].split("\r", 1)[0]
        same_line_tail_ch = same_line_after.lstrip(" \t")[:1]

        is_code_kwarg = (
            not q_char
            and sep_char == "="
            and bool(key_ident)
            and not key_ident.isupper()
            and (before_on_line.endswith(("(", ",")) or (not before_on_line and same_line_tail_ch in {",", ")"}))
            and bool(_PURE_CODE_KWARG_VAR_RE.fullmatch(st))
        )
        is_code_dict_var = (
            not q_char
            and sep_char == ":"
            and (same_line_tail_ch == "," or (same_line_tail_ch == "}" and bool(key_ident) and not key_ident.isupper()))
            and bool(_CAMEL_OR_SNAKE_DICT_VAR_RE.fullmatch(st))
        )
        is_ru_prose_after_colon = (
            not q_char
            and sep_char == ":"
            and bool(_PURE_CYRILLIC_WORD_RE.fullmatch(st))
            and same_line_after.startswith(" ")
        )
        is_prose_ru_label = bool(
            q_char
            and sep_char == ":"
            and " " in st
            and _CYRILLIC_WORD_RE.search(st)
            and not _FORBIDDEN_IN_PROSE_LABEL_RE.search(st)
        )
        if (
            REDACTED_MARKER in val or "://" in val or low in _NON_SECRET_BAREWORDS or bool(_SEMVER_VAL_RE.fullmatch(st))
            or low.startswith(_PLACEHOLDER_PREFIXES) or is_prose_ru_label or is_code_kwarg or is_code_dict_var or is_ru_prose_after_colon
            or st.startswith(("${", "$(")) or (st.startswith("<") and st.endswith(">"))
            or (not q_char and (val.startswith(("$", "{", "<")) or any(c in val for c in "()[]") or st.isdigit() or _SAFE_CODE_ATTR_RE.fullmatch(st) or len(st) < 6))
        ):
            return match.group(0)
        changed = True
        return f"{prefix}{q_char}{REDACTED_MARKER}{q_char}"

    return _ASSIGN_SECRET_RE.sub(_replace, segment), changed


def redact_fortress_secrets(raw_text: str) -> tuple[str, bool]:
    """Идемпотентная и симметричная маскировка секретов с разбиением по `<REDACTED_SECRET>` перед каждым шагом."""
    if not raw_text:
        return "", False
    steps: tuple[Callable[[str], tuple[str, bool]], ...] = (
        _regex_sub_step(_URI_PASSWORD_RE, rf"\1{REDACTED_MARKER}\3"),
        _regex_sub_step(_TG_BOT_URL_TOKEN_RE, rf"\1{REDACTED_MARKER}"),
        _regex_sub_step(_BEARER_TOKEN_RE, rf"\1{REDACTED_MARKER}"),
        _cli_secret_step,
        _assign_secret_step,
        _regex_sub_step(PEM_BLOCK_RE, REDACTED_MARKER),
        _regex_sub_step(_PEM_HEADER_RE, REDACTED_MARKER),
        _regex_sub_step(_EXTRA_STANDALONE_TOKENS_RE, REDACTED_MARKER),
    )
    current, found_any = raw_text, False
    for step in steps:
        current, step_hit = _apply_step_to_unredacted(current, step)
        found_any = found_any or step_hit
    return current, found_any
