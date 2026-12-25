"""
Сквозной шлюз доказательств `prod-fortress-auditor` (`352/352` пунктов + `GATE-01..GATE-11` + `quality_signals`).
По умолчанию работает `100% read-only` (`write_verdict=False`).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import (
    BLOCKING_MEDIUM_CONTOURS,
    SCHEMA_VERSION,
    SHARD_IDS,
    TOTAL_CATALOG_ITEMS,
    VERDICT_FORTRESS_CERTIFIED,
    VERDICT_RELEASE_BLOCKED,
    VERDICT_REPO_READY_PENDING_VPS,
    atomic_write_json_stdlib,
)
from .catalog_loader import load_full_catalog
from .evidence_rules import ALLOWED_EVIDENCE_BY_KIND_AND_STATUS, validate_evidence_entry, validate_lead_entry, validate_shard_item
from .models_and_paths import (
    is_doc_only_evidence_list,
    normalize_http_endpoint_key,
    open_existing_run_dir,
    read_safe_json_artifact,
    redact_fortress_secrets,
)
from .quality_signals import compute_audit_quality_signals
from .repo_manifest import load_verified_manifest_files
from .swarm_tribunal import evaluate_tribunal_and_merge

MAX_ALLOWED_EVENT_LOOP_LAG_MS: float = 250.0
_VALID_ENDPOINT_CLS: frozenset[str] = frozenset({"protected_by_middleware_or_guard", "intentionally_public"})


def _canon_ep_key(raw_key: str) -> str:
    parts = raw_key.strip().split(None, 1)
    return normalize_http_endpoint_key(parts[0], parts[1]) if len(parts) == 2 else raw_key.strip()


def _evaluate_gate_02_endpoints(
    unprotected_endpoints: list[str], arbiter_data: dict[str, Any], arbiter_present: bool,
    require_tribunal: bool, effective_items: dict[str, dict[str, Any]], project_root: Path, errors: list[str],
    audited_files: frozenset[str] | None = None,
) -> tuple[bool, str]:
    if not unprotected_endpoints:
        return True, "Все обнаруженные HTTP-маршруты защищены локальными/роутерными зависимостями (или маршрутов нет)."
    auth_fail_flagged = any(effective_items.get(cid, {}).get("status") == "FAIL" for cid in ("AUTHZ-02", "API-01"))
    raw_cls_map = arbiter_data.get("endpoint_auth_classifications")
    if arbiter_present and raw_cls_map is not None and not isinstance(raw_cls_map, dict):
        errors.append("INVALID_ENDPOINT_CLASSIFICATIONS: endpoint_auth_classifications обязан быть объектом.")
        return False, "Некорректный формат endpoint_auth_classifications."

    norm_cls_map = {_canon_ep_key(k): v for k, v in (raw_cls_map or {}).items() if isinstance(k, str)} if isinstance(raw_cls_map, dict) else {}
    missing_or_invalid: list[str] = []
    allowed_ev = ALLOWED_EVIDENCE_BY_KIND_AND_STATUS[("code", "PASS")]

    for raw_ep in unprotected_endpoints:
        ep_key = _canon_ep_key(raw_ep)
        cls_entry = norm_cls_map.get(ep_key)
        if not isinstance(cls_entry, dict):
            if not auth_fail_flagged:
                missing_or_invalid.append(ep_key)
                if require_tribunal:
                    errors.append(f"UNCLASSIFIED_UNPROTECTED_ENDPOINT [{ep_key}]: маршрут без локального auth не классифицирован в GATE-02 и не отмечен FAIL в AUTHZ-02/API-01.")
            continue
        cls_type, just, ev_list = cls_entry.get("classification"), cls_entry.get("justification", ""), cls_entry.get("evidence")
        if cls_type not in _VALID_ENDPOINT_CLS:
            errors.append(f"INVALID_GATE02_CLASSIFICATION [{ep_key}]: classification={cls_type!r}.")
            missing_or_invalid.append(ep_key)
            continue
        if cls_type == "intentionally_public" and (not isinstance(just, str) or not just.strip()):
            errors.append(f"MISSING_GATE02_JUSTIFICATION [{ep_key}]: для intentionally_public обязателен justification.")
            missing_or_invalid.append(ep_key)
            continue
        if isinstance(just, str) and redact_fortress_secrets(just)[1]:
            errors.append(f"UNREDACTED_SECRET_IN_EVIDENCE [GATE-02:{ep_key}]: сырой секрет в justification.")
            missing_or_invalid.append(ep_key)
            continue
        if not isinstance(ev_list, list) or not ev_list:
            errors.append(f"MISSING_GATE02_EVIDENCE [{ep_key}]: оба класса GATE-02 требуют проверяемого evidence с диска.")
            missing_or_invalid.append(ep_key)
            continue
        if cls_type == "protected_by_middleware_or_guard" and is_doc_only_evidence_list(ev_list):
            errors.append(f"DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS [GATE-02:{ep_key}]: защита маршрута не может доказываться только документацией (.md/.rst).")
            missing_or_invalid.append(ep_key)
            continue
        ev_errs = [e for ev in ev_list for e in validate_evidence_entry(ev, project_root, f"GATE-02:{ep_key}", allowed_ev, audited_files)]
        if ev_errs:
            errors.extend(ev_errs)
            missing_or_invalid.append(ep_key)

    if auth_fail_flagged:
        return False, "Зафиксирован FAIL неавторизованных маршрутов (AUTHZ-02 / API-01)."
    if missing_or_invalid:
        return False, f"Не классифицированы маршруты без локального auth: {missing_or_invalid}"
    return True, f"Доказательно классифицированы все {len(unprotected_endpoints)} маршрутов без локального auth."


def _num_or(val: Any, default: float) -> float:
    return float(val) if isinstance(val, (int, float)) and not isinstance(val, bool) else default


def _check_active_probes(active_categories: set[str], sandbox_present: bool, sandbox_data: dict[str, Any]) -> tuple[bool, list[str], bool]:
    if not active_categories and not sandbox_present:
        return True, [], True
    missing_cats: list[str] = []
    cat_probes = sandbox_data.get("category_probes") if isinstance(sandbox_data.get("category_probes"), dict) else {}
    lm = sandbox_data.get("load_metrics") if isinstance(sandbox_data.get("load_metrics"), dict) else {}
    tot_req, h5xx, unhand, lag_ms = (
        _num_or(lm.get("total_requests"), 0.0),
        _num_or(lm.get("http_5xx"), 0.0),
        _num_or(lm.get("unhandled_errors"), 0.0),
        _num_or(lm.get("max_event_loop_lag_ms"), 9999.0),
    )

    for cat in sorted(active_categories):
        if cat == "load_and_loop_lag":
            p = cat_probes.get("load_and_loop_lag")
            if not sandbox_present or not lm or tot_req <= 0 or (
                p is not None and (not isinstance(p, dict) or p.get("status") != "executed" or p.get("passed") is not True)
            ):
                missing_cats.append(cat)
        else:
            p = cat_probes.get(cat)
            if not sandbox_present or not isinstance(p, dict) or p.get("status") != "executed" or p.get("passed") is not True:
                missing_cats.append(cat)

    load_ok = not (sandbox_present and lm and unhand > 0)
    if "load_and_loop_lag" in active_categories and (
        not sandbox_present or not lm or tot_req <= 0 or h5xx > 0 or unhand > 0 or lag_ms > MAX_ALLOWED_EVENT_LOOP_LAG_MS
    ):
        load_ok = False
    return (len(missing_cats) == 0), missing_cats, load_ok


def verify_full_audit_run(
    raw_run_dir: str | Path, raw_project_root: str | Path | None = None,
    catalog_dir: str | Path | None = None, require_tribunal: bool = False, write_verdict: bool = False,
    arbiter_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Сквозная верификация `<run_dir>`: полнота `352/352`, SHA-256 манифест, Трибунал и `GATE-01..GATE-11`."""
    run_dir, project_root = open_existing_run_dir(raw_run_dir, raw_project_root)
    inv = read_safe_json_artifact(run_dir / "inventory.json")
    catalog = load_full_catalog(catalog_dir)
    catalog_items: dict[str, dict[str, Any]] = catalog["items_by_id"]
    errors: list[str] = []

    try:
        static_scan = read_safe_json_artifact(run_dir / "static_security_scan.json")
    except ValueError as exc:
        errors.append(f"STATIC_SCAN_MISSING_OR_INVALID: {exc}")
        static_scan = {}

    auto_facts: dict[str, Any] = {}
    af_path = run_dir / "auto_facts.json"
    if os.path.lexists(af_path):
        try:
            auto_facts = read_safe_json_artifact(af_path)
        except ValueError:
            auto_facts = {}

    manifest_ok, audited_files = load_verified_manifest_files(run_dir, project_root, inv, errors)

    comp_flags = inv.get("component_flags") if isinstance(inv.get("component_flags"), dict) else {}
    base_items: dict[str, dict[str, Any]] = {}
    shard_leads: dict[str, dict[str, Any]] = {}
    seen_lead_ids: set[str] = set()

    for shard_id in SHARD_IDS:
        expected_ids = {it["id"]: it for it in catalog["shards"][shard_id]["items"]}
        try:
            s_obj = read_safe_json_artifact(run_dir / "shard_results" / f"{shard_id}.json")
            if s_obj.get("shard_id") != shard_id or not isinstance(s_obj.get("items"), list):
                errors.append(f"INVALID_SHARD_HEADER [{shard_id}]: некорректный shard_id или список items.")
            else:
                seen_local: set[str] = set()
                for raw_it in s_obj["items"]:
                    iid = raw_it.get("id") if isinstance(raw_it, dict) else None
                    if not isinstance(iid, str) or iid not in expected_ids or iid in seen_local:
                        errors.append(f"INVALID_OR_DUPLICATE_ITEM [{shard_id}]: id={iid!r}.")
                        continue
                    seen_local.add(iid)
                    it_errs = validate_shard_item(raw_it, expected_ids[iid], project_root, comp_flags, audited_files)
                    errors.extend(it_errs)
                    if not it_errs:
                        base_items[iid] = raw_it
                miss = sorted(set(expected_ids.keys()) - seen_local)
                if miss:
                    errors.append(f"MISSING_SHARD_ITEMS [{shard_id}]: отсутствуют {miss}.")
        except ValueError as exc:
            errors.append(f"SHARD_MISSING_OR_INVALID [{shard_id}]: {exc}")

        shard_num = shard_id.split("_")[1]
        try:
            l_obj = read_safe_json_artifact(run_dir / "cross_leads" / f"leads_{shard_num}.json")
            if l_obj.get("shard_id") != shard_id or not isinstance(l_obj.get("leads"), list):
                errors.append(f"INVALID_LEADS_HEADER [{shard_id}]: некорректный заголовок leads_{shard_num}.json.")
            else:
                for ld in l_obj["leads"]:
                    l_errs = validate_lead_entry(ld, shard_id, project_root, catalog_items, seen_lead_ids, audited_files)
                    errors.extend(l_errs)
                    if not l_errs and isinstance(ld, dict):
                        shard_leads[ld["lead_id"]] = ld
        except ValueError as exc:
            errors.append(f"CROSS_LEADS_MISSING_OR_INVALID [{shard_id}]: {exc}")

    unchecked_count = TOTAL_CATALOG_ITEMS - len(base_items)
    tribunal = evaluate_tribunal_and_merge(
        run_dir, project_root, catalog_items, comp_flags, static_scan, base_items, shard_leads, seen_lead_ids, require_tribunal, arbiter_override, audited_files
    )
    errors.extend(tribunal["errors"])
    effective_items: dict[str, dict[str, Any]] = tribunal["effective_items"]

    prod_secrets, dotenv_files = static_scan.get("production_secrets_found") or [], static_scan.get("committed_dotenv_files") or []
    has_secret_fail = any(effective_items.get(cid, {}).get("status") == "FAIL" for cid in ("SEC-01", "TGBOT-01"))
    if (prod_secrets or dotenv_files) and (
        effective_items.get("SEC-01", {}).get("status") in {"PASS", "NA"} or not has_secret_fail
    ):
        errors.append("HARD_FACT_SECRET_CONTRADICTION: статический сканер нашёл боевые секреты/.env, но SEC-01/TGBOT-01 отмечены без FAIL.")

    load_extra = {"load_and_loop_lag"} if (comp_flags.get("has_http_endpoints") or comp_flags.get("has_telegram_bot")) else set()
    wave2a_probes = {catalog_items[cid]["required_probe_category"] for cid, it in base_items.items() if it.get("status") != "NA" and catalog_items[cid]["required_probe_category"] != "none"} | load_extra
    active_probes = {catalog_items[cid]["required_probe_category"] for cid, it in effective_items.items() if it.get("status") == "PASS" and catalog_items[cid]["required_probe_category"] != "none"} | load_extra

    crit_fails = high_fails = blocking_med_fails = non_blocking_fails = pass_cnt = na_cnt = needs_vps_cnt = fin_ai_fails = dr_hc_fails = 0
    for cid, it in effective_items.items():
        st, sev, contour = it.get("status"), it.get("effective_severity", catalog_items[cid]["severity_default"]), catalog_items[cid]["blocking_contour"]
        if st == "PASS":
            pass_cnt += 1
        elif st == "NA":
            na_cnt += 1
        elif st == "NEEDS_VPS":
            needs_vps_cnt += 1
        elif st == "FAIL":
            if sev == "Critical":
                crit_fails += 1
            elif sev == "High":
                high_fails += 1
            elif sev == "Medium" and contour in BLOCKING_MEDIUM_CONTOURS:
                blocking_med_fails += 1
            else:
                non_blocking_fails += 1
            fin_ai_fails += int(contour in {"payments", "ai_budget"})
            dr_hc_fails += int(cid.startswith("DR-") and sev in {"Critical", "High"})

    unprotected_eps = inv.get("http_endpoints_without_local_auth") if isinstance(inv.get("http_endpoints_without_local_auth"), list) else []
    g02_ok, g02_detail = _evaluate_gate_02_endpoints(unprotected_eps, tribunal["arbiter_data"], tribunal["arbiter_present"], require_tribunal, effective_items, project_root, errors, audited_files)
    probes_ok, missing_probes, load_ok = _check_active_probes(active_probes, tribunal["sandbox_present"], tribunal["sandbox_data"])
    leads_closed = (len(tribunal["all_leads"]) == len(tribunal["resolved_lead_ids"])) and not tribunal["reproduced_lead_ids"]
    quality_signals = compute_audit_quality_signals(
        effective_items, catalog_items, static_scan, auto_facts, tribunal["arbiter_data"]
    )

    gates: dict[str, dict[str, Any]] = {
        "GATE-01": {"passed": unchecked_count == 0 and manifest_ok and not errors, "detail": f"checked={len(base_items)}/{TOTAL_CATALOG_ITEMS}, manifest_ok={manifest_ok}"},
        "GATE-02": {"passed": g02_ok, "detail": g02_detail},
        "GATE-03": {"passed": not prod_secrets and not dotenv_files, "detail": f"prod_secrets={len(prod_secrets)}, committed_dotenv={len(dotenv_files)}"},
        "GATE-04": {"passed": crit_fails == 0 and high_fails == 0, "detail": f"critical_fails={crit_fails}, high_fails={high_fails}"},
        "GATE-05": {"passed": blocking_med_fails == 0, "detail": f"blocking_medium_fails={blocking_med_fails}"},
        "GATE-06": {"passed": leads_closed and (tribunal["arbiter_present"] or not require_tribunal), "detail": f"leads={len(tribunal['resolved_lead_ids'])}/{len(tribunal['all_leads'])}, reproduced={len(tribunal['reproduced_lead_ids'])}"},
        "GATE-07": {"passed": needs_vps_cnt == 0, "detail": f"needs_vps_count={needs_vps_cnt}"},
        "GATE-08": {"passed": probes_ok and tribunal["sandbox_failed_probes"] == 0, "detail": f"missing_probes={missing_probes}, failed_probes={tribunal['sandbox_failed_probes']}"},
        "GATE-09": {"passed": load_ok, "detail": f"load_and_loop_lag_ok={load_ok}"},
        "GATE-10": {"passed": fin_ai_fails == 0, "detail": f"payments_and_ai_fails={fin_ai_fails}"},
        "GATE-11": {"passed": dr_hc_fails == 0, "detail": f"dr_critical_or_high_fails={dr_hc_fails}"},
    }
    release_blocked = bool(
        errors or unchecked_count > 0 or prod_secrets or dotenv_files or crit_fails > 0 or high_fails > 0
        or blocking_med_fails > 0 or any(gid != "GATE-07" and not g["passed"] for gid, g in gates.items())
        or tribunal["sandbox_failed_probes"] > 0 or tribunal["reproduced_lead_ids"]
    )
    verdict = VERDICT_RELEASE_BLOCKED if release_blocked else (VERDICT_REPO_READY_PENDING_VPS if needs_vps_cnt > 0 else VERDICT_FORTRESS_CERTIFIED)

    result_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "ok": len(errors) == 0, "verdict": verdict, "gate_errors": len(errors), "errors": errors,
        "counts": {
            "total_catalog_items": TOTAL_CATALOG_ITEMS, "checked_count": len(base_items), "unchecked_count": unchecked_count,
            "pass_count": pass_cnt, "na_count": na_cnt, "needs_vps_count": needs_vps_cnt,
            "effective_critical_fails": crit_fails, "effective_high_fails": high_fails,
            "effective_blocking_medium_fails": blocking_med_fails, "non_blocking_fails": non_blocking_fails,
            "production_secrets_count": len(prod_secrets), "committed_dotenv_count": len(dotenv_files),
            "sandbox_failed_probes": tribunal["sandbox_failed_probes"], "reproduced_leads_count": len(tribunal["reproduced_lead_ids"]),
        },
        "wave2a_probe_categories": sorted(wave2a_probes), "active_probe_categories": sorted(active_probes),
        "gates": gates, "quality_signals": quality_signals, "vps_overrides_applied": tribunal["vps_overrides_present"],
        "effective_items": effective_items,
    }
    if write_verdict:
        atomic_write_json_stdlib(run_dir / "gate_verdict.json", {k: v for k, v in result_payload.items() if k != "effective_items"})
    return result_payload
