"""
Машинный арбитраж `/swarm`-Трибунала: валидация наводок `L-XX-YY`, решений `arbiter_review.json`,
стенда `sandbox_results.json`, криптографическая сверка `TAMPERED_VPS_OVERRIDES` и монотонное слияние.
"""

from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path
from typing import Any

from backend.core.models import compute_sha256_bytes

from . import ACTIVE_PROBE_CATEGORIES_SET, SUPPORTED_VPS_OR_CONFIG_IDS, VALID_SEVERITIES
from .evidence_rules import ALLOWED_EVIDENCE_BY_KIND_AND_STATUS, validate_evidence_entry, validate_lead_entry, validate_shard_item
from .models_and_paths import is_doc_only_evidence_list, max_severity, read_safe_json_artifact, read_safe_raw_bytes, redact_fortress_secrets
from .vps_ingestor import MAX_VPS_SNAPSHOT_BYTES, evaluate_vps_snapshot, redact_vps_json_tree

_VALID_PROBE_STATUSES: frozenset[str] = frozenset({"executed", "skipped", "error"})
_VALID_LEAD_RESOLUTIONS: frozenset[str] = frozenset({"confirmed_fail", "disproved_safe", "not_applicable"})


def _is_num(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _validate_sandbox_artifact(sandbox_data: dict[str, Any], errors: list[str]) -> tuple[int, list[str]]:
    failed_probes, reproduced_leads = 0, []
    cat_probes = sandbox_data.get("category_probes")
    if not isinstance(cat_probes, dict):
        errors.append("INVALID_SANDBOX_SCHEMA: поле category_probes обязано быть объектом.")
    else:
        for cat_name, p_obj in cat_probes.items():
            if cat_name not in ACTIVE_PROBE_CATEGORIES_SET or not isinstance(p_obj, dict):
                errors.append(f"INVALID_SANDBOX_CATEGORY_PROBE [{cat_name}]: неизвестная категория или не объект.")
                continue
            st, passed, summary = p_obj.get("status"), p_obj.get("passed"), p_obj.get("summary", "")
            if st not in _VALID_PROBE_STATUSES or type(passed) is not bool or not isinstance(summary, str):
                errors.append(f"INVALID_SANDBOX_PROBE_FIELDS [{cat_name}]: некорректные поля status/passed/summary.")
                continue
            if redact_fortress_secrets(summary)[1]:
                errors.append(f"UNREDACTED_SECRET_IN_EVIDENCE [sandbox:{cat_name}]: сырой секрет в summary.")
            if st == "error" or (st == "executed" and not passed):
                failed_probes += 1

    lead_probes = sandbox_data.get("lead_probes")
    if not isinstance(lead_probes, dict):
        errors.append("INVALID_SANDBOX_SCHEMA: поле lead_probes обязано быть объектом.")
    else:
        for lid, l_obj in lead_probes.items():
            if not isinstance(l_obj, dict):
                errors.append(f"INVALID_SANDBOX_LEAD_PROBE [{lid}]: запись обязана быть объектом.")
                continue
            st, repro, asum = l_obj.get("status"), l_obj.get("reproduced"), l_obj.get("assertion_summary", "")
            if st not in _VALID_PROBE_STATUSES or type(repro) is not bool or not isinstance(asum, str):
                errors.append(f"INVALID_SANDBOX_LEAD_FIELDS [{lid}]: некорректные поля status/reproduced/assertion_summary.")
                continue
            if redact_fortress_secrets(asum)[1]:
                errors.append(f"UNREDACTED_SECRET_IN_EVIDENCE [sandbox:{lid}]: сырой секрет в assertion_summary.")
            if repro is True:
                reproduced_leads.append(lid)

    lm = sandbox_data.get("load_metrics")
    if lm is not None and not isinstance(lm, dict):
        errors.append("INVALID_SANDBOX_LOAD_METRICS: поле load_metrics обязано быть объектом.")
    elif isinstance(lm, dict) and lm:
        for req_num in ("total_requests", "http_5xx", "unhandled_errors", "max_event_loop_lag_ms"):
            if not _is_num(lm.get(req_num)):
                errors.append(f"INVALID_LOAD_METRIC [{req_num}]: ожидалось число (int/float, не bool).")
    return failed_probes, reproduced_leads


def _apply_arbiter_review(
    arbiter: dict[str, Any], effective: dict[str, dict[str, Any]], base_items: dict[str, dict[str, Any]],
    catalog_items: dict[str, dict[str, Any]], component_flags: dict[str, bool], project_root: Path,
    static_scan: dict[str, Any], sandbox_data: dict[str, Any], all_leads: dict[str, dict[str, Any]],
    seen_lead_ids: set[str], errors: list[str], audited_files: frozenset[str] | None = None,
) -> None:
    prod_secrets = static_scan.get("production_secrets_found") or []
    dotenv_files = static_scan.get("committed_dotenv_files") or []
    has_hard_secrets = bool(prod_secrets or dotenv_files)
    secret_files = {str(s.get("file")) for s in prod_secrets if isinstance(s, dict)} | set(dotenv_files)
    cat_probes = sandbox_data.get("category_probes") if isinstance(sandbox_data.get("category_probes"), dict) else {}
    lead_probes = sandbox_data.get("lead_probes") if isinstance(sandbox_data.get("lead_probes"), dict) else {}
    repro_cids = {all_leads[lid]["checklist_id"] for lid, lp in lead_probes.items() if isinstance(lp, dict) and lp.get("reproduced") is True and lid in all_leads}

    touched_cids: set[str] = set()
    raw_discards = arbiter.get("discarded_hallucinations", [])
    if not isinstance(raw_discards, list):
        errors.append("INVALID_ARBITER_DISCARDS: поле discarded_hallucinations обязано быть списком.")
        raw_discards = []
    for entry in raw_discards:
        if not isinstance(entry, dict):
            errors.append("INVALID_ARBITER_DISCARD: элемент обязан быть объектом.")
            continue
        cid, new_st = entry.get("checklist_id"), entry.get("new_status")
        if not isinstance(cid, str) or cid not in catalog_items or cid not in base_items:
            errors.append(f"UNKNOWN_ARBITER_CHECKLIST_ID [{cid}]: неизвестный пункт.")
            continue
        if cid in touched_cids:
            errors.append(f"DUPLICATE_ARBITER_DECISION [{cid}]: повторное решение Арбитра.")
            continue
        touched_cids.add(cid)
        if base_items[cid].get("status") != "FAIL" or new_st not in {"PASS", "NA"}:
            errors.append(f"INVALID_DISCARD_TRANSITION [{cid}]: разрешён только переход FAIL -> PASS/NA.")
            continue
        refs_secret = any(isinstance(ev, dict) and ev.get("file") in secret_files for ev in base_items[cid].get("evidence", []))
        if has_hard_secrets and (cid in {"SEC-01", "TGBOT-01"} or refs_secret):
            errors.append(f"CANNOT_DISCARD_HARD_SECRET_FACT [{cid}]: запрещено снимать FAIL при найденных боевых секретах/.env.")
            continue
        req_probe = catalog_items[cid]["required_probe_category"]
        p_info = cat_probes.get(req_probe) if req_probe != "none" else None
        if cid in repro_cids or (isinstance(p_info, dict) and (p_info.get("passed") is False or p_info.get("status") == "error")):
            errors.append(f"CANNOT_DISCARD_SANDBOX_FAILURE [{cid}]: запрещено снимать FAIL при провале пробы sandbox.")
            continue
        reason = entry.get("reason_ru", "")
        if not isinstance(reason, str) or not reason.strip():
            errors.append(f"EMPTY_ARBITER_REASON [{cid}]: пустое поле reason_ru.")
            continue
        if redact_fortress_secrets(reason)[1]:
            errors.append(f"UNREDACTED_SECRET_IN_EVIDENCE [arbiter:{cid}]: сырой секрет в reason_ru.")
        synth = {
            "id": cid, "status": new_st, "severity": catalog_items[cid]["severity_default"],
            "finding_title_ru": "", "impact_ru": "", "remediation_ru": "",
            "na_reason_ru": entry.get("na_reason_ru") or reason,
            "na_override_evidence": entry.get("evidence", []) if new_st == "NA" else [],
            "evidence": [] if new_st == "NA" else entry.get("evidence", []),
        }
        item_errs = validate_shard_item(synth, catalog_items[cid], project_root, component_flags, audited_files)
        errors.extend(item_errs)
        if not item_errs:
            effective[cid] = synth

    raw_overrides = arbiter.get("status_overrides", [])
    if not isinstance(raw_overrides, list):
        errors.append("INVALID_ARBITER_OVERRIDES: поле status_overrides обязано быть списком.")
        raw_overrides = []
    for entry in raw_overrides:
        if not isinstance(entry, dict):
            errors.append("INVALID_ARBITER_OVERRIDE: элемент обязан быть объектом.")
            continue
        cid, new_st = entry.get("checklist_id"), entry.get("new_status")
        if not isinstance(cid, str) or cid not in catalog_items or cid not in base_items:
            errors.append(f"UNKNOWN_ARBITER_CHECKLIST_ID [{cid}]: неизвестный пункт.")
            continue
        if cid in touched_cids:
            errors.append(f"DUPLICATE_ARBITER_DECISION [{cid}]: конфликт решений Арбитра.")
            continue
        touched_cids.add(cid)
        old_st = base_items[cid].get("status")
        if new_st == "PASS" and (old_st != "NEEDS_VPS" or cid not in SUPPORTED_VPS_OR_CONFIG_IDS):
            errors.append(f"INVALID_OVERRIDE_TO_PASS [{cid}]: переход в PASS разрешён только из NEEDS_VPS для vps_or_config.")
            continue
        if new_st not in {"FAIL", "PASS"}:
            errors.append(f"INVALID_OVERRIDE_STATUS [{cid}]: недопустимый new_status={new_st!r}.")
            continue
        sev = entry.get("severity", catalog_items[cid]["severity_default"])
        if sev not in VALID_SEVERITIES:
            errors.append(f"INVALID_OVERRIDE_SEVERITY [{cid}]: severity={sev!r}.")
            continue
        synth = {
            "id": cid, "status": new_st,
            "severity": max_severity(sev, str(base_items[cid].get("severity") or catalog_items[cid]["severity_default"])),
            "finding_title_ru": entry.get("finding_title_ru", ""), "impact_ru": entry.get("impact_ru", ""),
            "remediation_ru": entry.get("remediation_ru", ""), "na_reason_ru": "",
            "na_override_evidence": [], "evidence": entry.get("evidence", []),
        }
        item_errs = validate_shard_item(synth, catalog_items[cid], project_root, component_flags, audited_files)
        errors.extend(item_errs)
        if not item_errs:
            effective[cid] = synth

    disc_leads = arbiter.get("arbiter_discovered_leads", [])
    if not isinstance(disc_leads, list):
        errors.append("INVALID_ARBITER_LEADS: arbiter_discovered_leads обязан быть списком.")
    else:
        for ld in disc_leads:
            l_errs = validate_lead_entry(ld, None, project_root, catalog_items, seen_lead_ids, audited_files)
            errors.extend(l_errs)
            if not l_errs and isinstance(ld, dict):
                all_leads[ld["lead_id"]] = ld


def _verify_and_merge_vps_overrides(
    run_dir: Path, effective: dict[str, dict[str, Any]], catalog_items: dict[str, dict[str, Any]],
    component_flags: dict[str, bool], errors: list[str],
) -> bool:
    ov_path = run_dir / "vps_ingested_overrides.json"
    if not os.path.lexists(ov_path):
        return False
    try:
        ov_data = read_safe_json_artifact(ov_path)
        snap_bytes = read_safe_raw_bytes(run_dir / "vps_snapshot.json", max_bytes=MAX_VPS_SNAPSHOT_BYTES)
        parsed_snap = json.loads(snap_bytes.decode("utf-8"))
        if redact_vps_json_tree(parsed_snap)[1]:
            errors.append("TAMPERED_VPS_OVERRIDES: в vps_snapshot.json обнаружены незамаскированные секреты.")
            return True
        expected = evaluate_vps_snapshot(parsed_snap, has_docker=bool(component_flags.get("has_docker")))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append(f"TAMPERED_VPS_OVERRIDES: ошибка чтения или валидации снимка VPS ({exc}).")
        return True

    if ov_data.get("snapshot_sha256") != compute_sha256_bytes(snap_bytes) or ov_data.get("items") != expected["items"]:
        errors.append("TAMPERED_VPS_OVERRIDES: нарушена криптографическая или логическая целостность vps_ingested_overrides.json.")
        return True

    for rule_id, vps_item in expected["items"].items():
        if rule_id not in effective or rule_id not in catalog_items:
            continue
        cur, cur_st, vps_st = effective[rule_id], effective[rule_id].get("status"), vps_item["status"]
        if cur_st == "FAIL":
            if vps_st == "FAIL":
                cur["severity"] = max_severity(str(cur.get("severity", "Medium")), vps_item["severity"])
                cur["vps_fact"] = vps_item["vps_fact"]
        elif vps_st == "FAIL":
            cur.update({
                "status": "FAIL", "severity": max_severity(vps_item["severity"], catalog_items[rule_id]["severity_default"]),
                "finding_title_ru": vps_item["finding_title_ru"], "impact_ru": vps_item["impact_ru"],
                "remediation_ru": vps_item["remediation_ru"], "vps_fact": vps_item["vps_fact"],
            })
        elif vps_st == "PASS" and cur_st in {"NEEDS_VPS", "PASS"}:
            cur["status"] = "PASS"
            cur["vps_fact"] = vps_item["vps_fact"]
    return True


def evaluate_tribunal_and_merge(
    run_dir: Path, project_root: Path, catalog_items: dict[str, dict[str, Any]], component_flags: dict[str, bool],
    static_scan: dict[str, Any], base_items: dict[str, dict[str, Any]], shard_leads: dict[str, dict[str, Any]],
    seen_lead_ids: set[str], require_tribunal: bool, arbiter_override: dict[str, Any] | None = None,
    audited_files: frozenset[str] | None = None,
) -> dict[str, Any]:
    """Сливает шарды, `sandbox_results.json`, `arbiter_review.json` (или `arbiter_override`) и `vps_ingested_overrides.json`."""
    errors: list[str] = []
    effective, all_leads = deepcopy(base_items), dict(shard_leads)

    sandbox_path = run_dir / "sandbox_results.json"
    sandbox_present = os.path.lexists(sandbox_path)
    sandbox_data, sandbox_failed_probes, reproduced_lead_ids = {}, 0, []
    if sandbox_present:
        try:
            sandbox_data = read_safe_json_artifact(sandbox_path)
            sandbox_failed_probes, reproduced_lead_ids = _validate_sandbox_artifact(sandbox_data, errors)
        except ValueError as exc:
            errors.append(f"SANDBOX_ARTIFACT_INVALID: {exc}")

    if arbiter_override is not None:
        arbiter_present = True
        arbiter_data = arbiter_override
        _apply_arbiter_review(
            arbiter_data, effective, base_items, catalog_items, component_flags,
            project_root, static_scan, sandbox_data, all_leads, seen_lead_ids, errors, audited_files,
        )
    else:
        arbiter_path = run_dir / "arbiter_review.json"
        arbiter_present = os.path.lexists(arbiter_path)
        arbiter_data = {}
        if require_tribunal and not arbiter_present:
            errors.append("ARBITER_REVIEW_MISSING: при --require-tribunal обязателен файл arbiter_review.json.")
        elif arbiter_present:
            try:
                arbiter_data = read_safe_json_artifact(arbiter_path)
                _apply_arbiter_review(
                    arbiter_data, effective, base_items, catalog_items, component_flags,
                    project_root, static_scan, sandbox_data, all_leads, seen_lead_ids, errors, audited_files,
                )
            except ValueError as exc:
                errors.append(f"ARBITER_REVIEW_INVALID: {exc}")

    lead_probes = sandbox_data.get("lead_probes") if isinstance(sandbox_data.get("lead_probes"), dict) else {}
    raw_res = arbiter_data.get("lead_resolutions", {})
    if arbiter_present and not isinstance(raw_res, dict):
        errors.append("INVALID_LEAD_RESOLUTIONS: поле lead_resolutions обязано быть объектом.")
    lead_resolutions = raw_res if isinstance(raw_res, dict) else {}

    resolved_lead_ids: set[str] = set()
    for lid, lead_obj in sorted(all_leads.items()):
        cid = lead_obj["checklist_id"]
        lp = lead_probes.get(lid) if isinstance(lead_probes.get(lid), dict) else None
        if lp is not None and lp.get("status") == "executed":
            resolved_lead_ids.add(lid)
            if lp.get("reproduced") is True and cid in effective and effective[cid].get("status") != "FAIL":
                errors.append(f"LEAD_EXPLOIT_REPRODUCED_BUT_MARKED_PASS [{lid} -> {cid}]: эксплойт воспроизведён, но статус {effective[cid].get('status')}.")
        if lid in lead_resolutions:
            res_obj = lead_resolutions[lid]
            if not isinstance(res_obj, dict) or res_obj.get("resolution") not in _VALID_LEAD_RESOLUTIONS:
                errors.append(f"INVALID_LEAD_RESOLUTION_ENTRY [{lid}]: недопустимый формат resolution.")
                continue
            res_kind, summary_ru, ev_list = res_obj["resolution"], res_obj.get("summary_ru", ""), res_obj.get("evidence")
            if not isinstance(summary_ru, str) or not summary_ru.strip():
                errors.append(f"EMPTY_LEAD_RESOLUTION_SUMMARY [{lid}]: пустое поле summary_ru.")
            elif redact_fortress_secrets(summary_ru)[1]:
                errors.append(f"UNREDACTED_SECRET_IN_EVIDENCE [lead_resolution:{lid}]: сырой секрет в summary_ru.")
            allowed_k = ALLOWED_EVIDENCE_BY_KIND_AND_STATUS[("code", "PASS" if res_kind == "disproved_safe" else "FAIL")]
            if not isinstance(ev_list, list) or not ev_list:
                errors.append(f"EMPTY_LEAD_RESOLUTION_EVIDENCE [{lid}]: требуется непустой список evidence.")
            elif res_kind == "disproved_safe" and is_doc_only_evidence_list(ev_list):
                errors.append(f"DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS [{lid}:{cid}]: опровержение наводки не может опираться только на документацию (.md/.rst).")
            else:
                ev_errs = [e for ev in ev_list for e in validate_evidence_entry(ev, project_root, f"{lid}:{cid}", allowed_k, audited_files)]
                errors.extend(ev_errs)
                if not ev_errs:
                    if res_kind == "confirmed_fail" and cid in effective and effective[cid].get("status") != "FAIL":
                        errors.append(f"CONFIRMED_LEAD_NOT_MARKED_FAIL [{lid} -> {cid}]: наводка подтверждена, но пункт не FAIL.")
                    else:
                        resolved_lead_ids.add(lid)
        if (require_tribunal or arbiter_present) and lid not in resolved_lead_ids:
            errors.append(f"UNRESOLVED_SWARM_CROSS_LEAD (UNRESOLVED_CROSS_LEAD) [{lid}]: наводка не закрыта ни пробой стенда (status='executed'), ни Арбитром.")

    vps_overrides_present = _verify_and_merge_vps_overrides(run_dir, effective, catalog_items, component_flags, errors)
    for cid, eff_item in effective.items():
        cat_def = catalog_items[cid]["severity_default"]
        eff_item["effective_severity"] = max_severity(str(eff_item.get("severity") or cat_def), cat_def)

    return {
        "errors": errors, "effective_items": effective, "sandbox_present": sandbox_present,
        "sandbox_data": sandbox_data, "arbiter_present": arbiter_present, "arbiter_data": arbiter_data,
        "vps_overrides_present": vps_overrides_present, "all_leads": all_leads,
        "resolved_lead_ids": resolved_lead_ids, "reproduced_lead_ids": reproduced_lead_ids,
        "sandbox_failed_probes": sandbox_failed_probes,
    }
