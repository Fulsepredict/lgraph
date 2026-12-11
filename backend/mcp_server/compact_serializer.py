"""
Компактный детерминированный сериализатор JSON для MCP-ответов `simulate_change_impact`
и `inspect_node_or_search` с жёстким бюджетом по символам и байтам UTF-8.

Строго листовой модуль (только stdlib `copy`, `json`, `typing`) — гарантирует `0` циклов,
не мутирует входной словарь и сохраняет все ключи верхнего уровня и точные `omitted_counts`.
"""

from __future__ import annotations

import copy
import json
from typing import Any

MCP_JSON_MAX_CHARS: int = 6500
MCP_JSON_MAX_UTF8_BYTES: int = 7200

_COMPACT_DEP_FIELDS: tuple[str, ...] = ("uri", "rel_path", "edge_types", "confidence_tier", "min_depth")
_COMPACT_VIOLATION_KEYS: tuple[str, ...] = ("rule_id", "severity", "target_uri_or_path", "line_number")
_SIG_LIMITS: tuple[tuple[str, int], ...] = (("old_signature", 160), ("new_signature", 160))
_VIOLATION_LIMITS: tuple[tuple[str, int], ...] = (("evidence", 120), ("why_violated_ru", 160), ("how_to_fix_ru", 160))
_FTS_LIMITS: tuple[tuple[str, int], ...] = (("summary_ru", 180), ("signature", 180))
_CHILD_SIG_LIMITS: tuple[tuple[str, int], ...] = (("signature", 160),)
_PASSPORT_SIG_SOFT_CAP: int = 600
_MIN_BROKEN_CROSS_KEEP: int = 5
_MIN_TOUCHED_KEEP: int = 5
_TRUNC_SUFFIX: str = "..."


def _fits_budget(text: str, max_chars: int, max_bytes: int) -> bool:
    """Проверяет оба лимита: длину `str` в символах и размер UTF-8 в байтах."""
    return len(text) <= max_chars and len(text.encode("utf-8")) <= max_bytes


def _dumps_compact(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _truncate_str(value: Any, max_len: int) -> Any:
    if not isinstance(value, str) or len(value) <= max_len:
        return value
    if max_len <= len(_TRUNC_SUFFIX):
        return value[: max(0, max_len)]
    return value[: max_len - len(_TRUNC_SUFFIX)] + _TRUNC_SUFFIX


def _shorten_list_item_fields(
    data: dict[str, Any], list_key: str, field_limits: tuple[tuple[str, int], ...], max_chars: int, max_bytes: int
) -> str | None:
    items = data.get(list_key)
    if not isinstance(items, list) or not items:
        return None
    for item in items:
        if isinstance(item, dict):
            for field, limit in field_limits:
                if field in item:
                    item[field] = _truncate_str(item[field], limit)
    text = _dumps_compact(data)
    return text if _fits_budget(text, max_chars, max_bytes) else None


def _trim_list_tail(
    data: dict[str, Any], container: Any, key: str, omitted_key: str,
    omitted: dict[str, int], max_chars: int, max_bytes: int, min_keep: int = 0,
) -> str | None:
    """Бинарным поиском обрезает хвост `container[key]` и накапливает точный счётчик в `omitted`."""
    if not isinstance(container, dict) or not isinstance(raw_list := container.get(key), list):
        return None
    n = len(raw_list)
    floor = max(0, min(min_keep, n))
    if n <= floor:
        return None

    prev_omitted = omitted.get(omitted_key, 0)
    data["omitted_counts"] = omitted
    container[key] = raw_list[:floor]
    omitted[omitted_key] = prev_omitted + (n - floor)
    floor_text = _dumps_compact(data)
    if not _fits_budget(floor_text, max_chars, max_bytes):
        return None

    lo, hi, best_k, best_text = floor + 1, n - 1, floor, floor_text
    while lo <= hi:
        mid = (lo + hi) // 2
        container[key] = raw_list[:mid]
        omitted[omitted_key] = prev_omitted + (n - mid)
        cand_text = _dumps_compact(data)
        if _fits_budget(cand_text, max_chars, max_bytes):
            best_k, best_text, lo = mid, cand_text, mid + 1
        else:
            hi = mid - 1
    container[key] = raw_list[:best_k]
    omitted[omitted_key] = prev_omitted + (n - best_k)
    return best_text


def _shrink_str_field_to_fit(data: dict[str, Any], key: str, max_chars: int, max_bytes: int) -> str | None:
    """Бинарным поиском укорачивает `data[key]` (с монотонным ростом байт UTF-8) до попадания в бюджет."""
    raw = data.get(key)
    if not isinstance(raw, str) or not raw:
        return None
    data[key] = ""
    empty_text = _dumps_compact(data)
    if not _fits_budget(empty_text, max_chars, max_bytes):
        return None
    lo, hi, best_val, best_text = 1, max(0, len(raw) - len(_TRUNC_SUFFIX) - 1), "", empty_text
    while lo <= hi:
        mid = (lo + hi) // 2
        cand_val = raw[:mid] + _TRUNC_SUFFIX
        data[key] = cand_val
        cand_text = _dumps_compact(data)
        if _fits_budget(cand_text, max_chars, max_bytes):
            best_val, best_text, lo = cand_val, cand_text, mid + 1
        else:
            hi = mid - 1
    data[key] = best_val
    return best_text


def _compact_guardrail_violations(items: list[Any]) -> list[Any]:
    compacted: list[Any] = []
    for v in items:
        if not isinstance(v, dict):
            compacted.append(v)
            continue
        rec: dict[str, Any] = {k: v[k] for k in _COMPACT_VIOLATION_KEYS if k in v}
        for fk, lim in _VIOLATION_LIMITS:
            if fk in v:
                rec[fk] = _truncate_str(v[fk], lim)
        compacted.append(rec)
    return compacted


def format_compact_impact_json(
    report: dict[str, Any], max_chars: int = MCP_JSON_MAX_CHARS, max_bytes: int = MCP_JSON_MAX_UTF8_BYTES
) -> str:
    """Компактно сериализует отчёт `analyze_change_impact` в валидный JSON `<= max_chars` / `<= max_bytes`."""
    data = copy.deepcopy(report)
    pf = data.get("preflight")
    # Развязываем алиас `bridge_coverage is preflight["bridge_coverage"]` после `deepcopy`
    if isinstance(pf, dict) and isinstance(pf.get("bridge_coverage"), dict) and pf["bridge_coverage"] is data.get("bridge_coverage"):
        pf["bridge_coverage"] = copy.deepcopy(pf["bridge_coverage"])

    for dep_key in ("direct_dependents", "indirect_dependents", "related_tests"):
        if isinstance(data.get(dep_key), list):
            data[dep_key] = [
                {k: it[k] for k in _COMPACT_DEP_FIELDS if k in it} if isinstance(it, dict) else it
                for it in data[dep_key]
            ]

    broken_cross = 0
    if isinstance(data.get("cross_language_impacts"), list):
        data["cross_language_impacts"].sort(
            key=lambda x: 0 if isinstance(x, dict) and x.get("direction") == "broken_bridge_vs_head" else 1
        )
        broken_cross = sum(1 for x in data["cross_language_impacts"] if isinstance(x, dict) and x.get("direction") == "broken_bridge_vs_head")

    text = _dumps_compact(data)
    if _fits_budget(text, max_chars, max_bytes):
        return text

    omitted: dict[str, int] = {}
    bc = data.get("bridge_coverage")
    pf_bc = pf.get("bridge_coverage") if isinstance(pf, dict) else None
    pf_recall = pf.get("capsule_recall") if isinstance(pf, dict) else None

    # Этапы 1–3: вторичные списки, зависимые и выборки покрытия (сохраняя broken_bridge и первые touched до этапа 5)
    early_stages: list[tuple[Any, str, str, int]] = [
        *((data, k, k, 0) for k in ("indirect_dependents", "related_tests", "body_only_changes", "red_zone_items", "direct_dependents")),
        (data, "cross_language_impacts", "cross_language_impacts", min(broken_cross, _MIN_BROKEN_CROSS_KEEP)),
        (data, "touched_files", "touched_files", _MIN_TOUCHED_KEEP),
        *((data, k, k, 0) for k in ("unmatched_targets", "modified_c3_uris", "impacted_c3_uris")),
        (pf_bc, "unresolved_samples", "preflight.bridge_coverage.unresolved_samples", 0),
        (pf_bc, "unmatched_samples", "preflight.bridge_coverage.unmatched_samples", 0),
        (bc, "unresolved_samples", "bridge_coverage.unresolved_samples", 0),
        (bc, "unmatched_samples", "bridge_coverage.unmatched_samples", 0),
        (pf_recall, "edited_but_omitted_uris", "preflight.capsule_recall.edited_but_omitted_uris", 0),
    ]
    for container, key, om_key, floor in early_stages:
        if (fitted := _trim_list_tail(data, container, key, om_key, omitted, max_chars, max_bytes, floor)) is not None:
            return fitted

    # Этап 4: укорачивание длинных сигнатур в `signature_changes`, затем обрезка хвоста
    if (fitted := _shorten_list_item_fields(data, "signature_changes", _SIG_LIMITS, max_chars, max_bytes)) is not None:
        return fitted
    if (fitted := _trim_list_tail(data, data, "signature_changes", "signature_changes", omitted, max_chars, max_bytes)) is not None:
        return fitted

    # Этап 5: компактизация нарушений, хвосты preflight/guardrails, остаток и `summary_human_ru`
    if isinstance(data.get("guardrail_violations"), list) and data["guardrail_violations"]:
        data["guardrail_violations"] = _compact_guardrail_violations(data["guardrail_violations"])
        text = _dumps_compact(data)
        if _fits_budget(text, max_chars, max_bytes):
            return text

    late_stages: tuple[tuple[Any, str, str], ...] = (
        (pf, "unupdated_contract_partners", "preflight.unupdated_contract_partners"),
        (pf, "broken_callers_vs_head", "preflight.broken_callers_vs_head"),
        (pf, "broken_bridges_vs_head", "preflight.broken_bridges_vs_head"),
        (data, "guardrail_violations", "guardrail_violations"),
        (data, "touched_files", "touched_files"),
        (data, "cross_language_impacts", "cross_language_impacts"),
    )
    for container, key, om_key in late_stages:
        if (fitted := _trim_list_tail(data, container, key, om_key, omitted, max_chars, max_bytes)) is not None:
            return fitted

    if (fitted := _shrink_str_field_to_fit(data, "summary_human_ru", max_chars, max_bytes)) is not None:
        return fitted
    return _dumps_compact(data)


def format_compact_inspect_json(
    payload: dict[str, Any], max_chars: int = MCP_JSON_MAX_CHARS, max_bytes: int = MCP_JSON_MAX_UTF8_BYTES
) -> str:
    """Компактно сериализует ответ `inspect_node_or_search` (`exact_node_passport` или `fts5_search`)."""
    data = copy.deepcopy(payload)
    text = _dumps_compact(data)
    if _fits_budget(text, max_chars, max_bytes):
        return text

    omitted: dict[str, int] = {}
    if data.get("mode") == "fts5_search":
        if (fitted := _shorten_list_item_fields(data, "results", _FTS_LIMITS, max_chars, max_bytes)) is not None:
            return fitted
        if (fitted := _trim_list_tail(data, data, "results", "results", omitted, max_chars, max_bytes)) is not None:
            return fitted
        for str_key in ("hint", "query"):
            if (fitted := _shrink_str_field_to_fit(data, str_key, max_chars, max_bytes)) is not None:
                return fitted
        return _dumps_compact(data)

    for key in ("outbound_dependencies", "inbound_dependents"):
        if (fitted := _trim_list_tail(data, data, key, key, omitted, max_chars, max_bytes)) is not None:
            return fitted
    if (fitted := _shorten_list_item_fields(data, "children_symbols", _CHILD_SIG_LIMITS, max_chars, max_bytes)) is not None:
        return fitted
    for key in ("children_symbols", "cross_language_bridges"):
        if (fitted := _trim_list_tail(data, data, key, key, omitted, max_chars, max_bytes)) is not None:
            return fitted

    if isinstance(data.get("signature"), str) and len(data["signature"]) > _PASSPORT_SIG_SOFT_CAP:
        data["signature"] = _truncate_str(data["signature"], _PASSPORT_SIG_SOFT_CAP)
        text = _dumps_compact(data)
        if _fits_budget(text, max_chars, max_bytes):
            return text
    for str_key in ("summary_ru", "signature"):
        if (fitted := _shrink_str_field_to_fit(data, str_key, max_chars, max_bytes)) is not None:
            return fitted
    return _dumps_compact(data)
