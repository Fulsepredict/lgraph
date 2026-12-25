"""
Детерминированная телеметрия качества и анти-халтуры (`quality_signals.py`, `prod-fortress-auditor v2.1.0`).

Формирует для Арбитра-скептика и `owner_control_passport.md` объективную карту слепых зон лёгких моделей:
1. `reused_pass_citations` — массовое копирование одного и того же среза `(file, start, end)` в `>= 5` `PASS`-пунктов.
2. `config_only_on_code_pass` — закрытие `code`-пунктов статуса `PASS` одними только манифестами зависимостей.
3. `unaddressed_wave0_risks` — находки `dangerous_sinks` и `auto_facts.json`, по которым целевые пункты каталога
   остались не в `FAIL` (включая `PASS`, `NA`, `NEEDS_VPS`), а сам файл риска даже не процитирован.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

_MANIFEST_ONLY_SUFFIXES: frozenset[str] = frozenset({".txt", ".lock", ".toml", ".ini", ".cfg"})
_RISK_TO_CATALOG_IDS: dict[str, tuple[str, ...]] = {
    "raw_sql_interpolation": ("INJ-02", "DB-06"),
    "eval_or_exec": ("INJ-07", "INJ-10"),
    "shell_execution": ("INJ-07",),
    "unsafe_deserialization": ("INJ-10",),
    "dom_xss_sink": ("INJ-04", "INJ-05"),
    "telegram_initdata_unsafe": ("TGMWA-01", "TGMWA-02"),
    "tls_verify_disabled": ("SEC-09",),
    "wildcard_cors_with_credentials": ("API-09", "API-10"),
    "multiworker_bot_polling": ("TGWH-08",),
    "timing_unsafe_secret_compare": ("API-15", "TGWH-01", "TGMWA-01"),
    "insecure_random_for_secret": ("SEC-07", "AUTH-05", "AUTH-10"),
    "async_blocking_calls": ("TGBOT-09", "PERF-03"),
    "outbound_http_without_timeout": ("API-08",),
    "telegram_id_32bit_int": ("DB-07",),
    "float_money_column": ("DB-07", "PAY-11", "PAY-03"),
    "exposed_ports_without_loopback": ("INFRA-02",),
}
REUSE_PASS_THRESHOLD: int = 5


def _norm_rel(raw_file: Any) -> str:
    return str(raw_file or "").strip().replace("\\", "/")


def _is_manifest_only_file(rel_file: str) -> bool:
    p = Path(rel_file)
    return p.suffix.lower() in _MANIFEST_ONLY_SUFFIXES or p.name.lower() == "package.json"


def _collect_arbiter_cited_files(arbiter_data: dict[str, Any] | None) -> set[str]:
    cited: set[str] = set()
    if not isinstance(arbiter_data, dict):
        return cited
    buckets: list[Any] = [
        *(arbiter_data.get("discarded_hallucinations") or []),
        *(arbiter_data.get("status_overrides") or []),
        *((arbiter_data.get("endpoint_auth_classifications") or {}).values() if isinstance(arbiter_data.get("endpoint_auth_classifications"), dict) else []),
        *((arbiter_data.get("lead_resolutions") or {}).values() if isinstance(arbiter_data.get("lead_resolutions"), dict) else []),
    ]
    for entry in buckets:
        if not isinstance(entry, dict):
            continue
        for ev in entry.get("evidence") or []:
            if isinstance(ev, dict) and ev.get("file"):
                cited.add(_norm_rel(ev["file"]))
    return cited


def compute_audit_quality_signals(
    effective_items: dict[str, dict[str, Any]],
    catalog_items: dict[str, dict[str, Any]],
    static_scan: dict[str, Any],
    auto_facts: dict[str, Any] | None = None,
    arbiter_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Вычисляет read-only сигналы анти-халтуры без влияния на `gate_errors`."""
    slice_to_cids: dict[tuple[str, int, int], list[str]] = {}
    config_only_code_pass: list[str] = []

    for cid in sorted(effective_items.keys()):
        item = effective_items[cid]
        if item.get("status") != "PASS":
            continue
        evs = [e for e in (item.get("evidence") or []) if isinstance(e, dict) and isinstance(e.get("file"), str)]
        seen_for_item: set[tuple[str, int, int]] = set()
        for ev in evs:
            f_norm = _norm_rel(ev["file"])
            s_ln, e_ln = ev.get("start_line"), ev.get("end_line")
            if f_norm and type(s_ln) is int and type(e_ln) is int:
                key = (f_norm, s_ln, e_ln)
                if key not in seen_for_item:
                    seen_for_item.add(key)
                    slice_to_cids.setdefault(key, []).append(cid)

        cmeta = catalog_items.get(cid)
        if cmeta and cmeta.get("evidence_kind") == "code" and evs:
            if all(_is_manifest_only_file(_norm_rel(ev["file"])) for ev in evs):
                config_only_code_pass.append(cid)

    reused_list = [
        {"ref": [k[0], k[1], k[2]], "reuse_count": len(cids), "checklist_ids": cids}
        for k, cids in slice_to_cids.items()
        if len(cids) >= REUSE_PASS_THRESHOLD
    ]
    reused_list.sort(key=lambda x: (-x["reuse_count"], x["ref"][0], x["ref"][1]))

    raw_wave0_hits: list[tuple[str, str, int]] = []
    for sink in static_scan.get("dangerous_sinks") or []:
        if isinstance(sink, dict) and isinstance(sink.get("kind"), str) and isinstance(sink.get("file"), str):
            raw_wave0_hits.append((sink["kind"], _norm_rel(sink["file"]), int(sink.get("line") or 1)))

    facts = auto_facts if isinstance(auto_facts, dict) else {}
    code_risks = facts.get("code_risk_facts") if isinstance(facts.get("code_risk_facts"), dict) else {}
    for rk_group in ("async_blocking_calls", "outbound_http_without_timeout"):
        for hit in code_risks.get(rk_group) or []:
            ref = hit.get("ref") if isinstance(hit, dict) else None
            if isinstance(ref, list) and len(ref) >= 2:
                raw_wave0_hits.append((rk_group, _norm_rel(ref[0]), int(ref[1])))
    for dbr in code_risks.get("db_schema_risks") or []:
        ref = dbr.get("ref") if isinstance(dbr, dict) else None
        if isinstance(dbr, dict) and isinstance(dbr.get("kind"), str) and isinstance(ref, list) and len(ref) >= 2:
            raw_wave0_hits.append((dbr["kind"], _norm_rel(ref[0]), int(ref[1])))
    for comp in facts.get("compose_files") or []:
        if isinstance(comp, dict) and (comp.get("present_features") or {}).get("exposed_ports_without_loopback"):
            p_refs = (comp.get("refs") or {}).get("exposed_ports_without_loopback") or []
            ln = int(p_refs[0][1]) if (p_refs and isinstance(p_refs[0], list) and len(p_refs[0]) >= 2) else 1
            raw_wave0_hits.append(("exposed_ports_without_loopback", _norm_rel(comp.get("file")), ln))

    arb_cited = _collect_arbiter_cited_files(arbiter_data)
    unaddressed: list[dict[str, Any]] = []
    seen_hits: set[tuple[str, str, int]] = set()
    for kind, f_rel, line_no in raw_wave0_hits:
        if not f_rel or (kind, f_rel, line_no) in seen_hits:
            continue
        seen_hits.add((kind, f_rel, line_no))
        mapped_cids = [cid for cid in _RISK_TO_CATALOG_IDS.get(kind, ()) if cid in catalog_items and cid in effective_items]
        if not mapped_cids:
            continue
        any_failed = any(effective_items[cid].get("status") == "FAIL" for cid in mapped_cids)
        if any_failed or f_rel in arb_cited:
            continue
        file_cited_in_mapped = any(
            _norm_rel(ev.get("file")) == f_rel
            for cid in mapped_cids
            for ev in (effective_items[cid].get("evidence") or []) + (effective_items[cid].get("na_override_evidence") or [])
            if isinstance(ev, dict)
        )
        if not file_cited_in_mapped:
            unaddressed.append({"kind": kind, "file": f_rel, "line": line_no, "target_checklist_ids": mapped_cids})

    return {
        "reused_pass_citations": reused_list[:12],
        "config_only_on_code_pass": config_only_code_pass[:40],
        "unaddressed_wave0_risks": unaddressed[:30],
    }
