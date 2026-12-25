"""
Детерминированная гидратация компактного обзора Арбитра Волны 2Б (`hydrate-arbiter`, `<= 350` строк).

Разворачивает ссылки `"refs": [["file.py", start_line, end_line]]` для `discarded_hallucinations`,
`status_overrides`, `endpoint_auth_classifications` (`GATE-02`) и `lead_resolutions`, записывая
`arbiter_review.json` только при `0` ошибок гидратации (`All-or-Nothing`) и проверяя `verify --require-tribunal`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION, atomic_write_json_stdlib
from .catalog_loader import load_full_catalog
from .evidence_gate import verify_full_audit_run
from .models_and_paths import open_existing_run_dir, read_safe_json_artifact
from .repo_manifest import load_verified_manifest_files
from .shard_hydrator import (
    FileCacheType,
    clean_redacted_text,
    collect_hydrated_evidence,
    read_safe_compact_input,
)


def hydrate_compact_arbiter(
    raw_run_dir: str | Path,
    raw_compact_path: str | Path,
    raw_project_root: str | Path | None = None,
    catalog_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Гидрирует компактный `arbiter_review` (`refs` -> `evidence`), пишет файл при `0` ошибок и проверяет Трибунал."""
    run_dir, project_root = open_existing_run_dir(raw_run_dir, raw_project_root)
    compact = read_safe_compact_input(raw_compact_path, project_root, run_dir)
    inv = read_safe_json_artifact(run_dir / "inventory.json")
    catalog = load_full_catalog(catalog_dir)
    cat_items = catalog["items_by_id"]
    cache: FileCacheType = {}
    hydration_errors: list[str] = []
    _, audited_files = load_verified_manifest_files(run_dir, project_root, inv, hydration_errors)

    disc_out: list[dict[str, Any]] = []
    raw_disc = compact.get("discarded_hallucinations", [])
    if not isinstance(raw_disc, list):
        hydration_errors.append("INVALID_ARBITER_DISCARDS: discarded_hallucinations обязан быть списком.")
    else:
        for ent in raw_disc:
            if not isinstance(ent, dict):
                hydration_errors.append("INVALID_ARBITER_DISCARD: элемент обязан быть объектом.")
                continue
            cid = str(ent.get("checklist_id") or "")
            ek = cat_items[cid]["evidence_kind"] if cid in cat_items else "code"
            evs = collect_hydrated_evidence(ent, project_root, ek, f"arbiter_discard:{cid}", cache, hydration_errors, audited_files=audited_files)
            disc_out.append({
                "checklist_id": cid,
                "new_status": ent.get("new_status"),
                "reason_ru": clean_redacted_text(ent.get("reason_ru") or ent.get("na_reason_ru")),
                "na_reason_ru": clean_redacted_text(ent.get("na_reason_ru") or ent.get("reason_ru")),
                "evidence": evs,
            })

    ov_out: list[dict[str, Any]] = []
    raw_ov = compact.get("status_overrides", [])
    if not isinstance(raw_ov, list):
        hydration_errors.append("INVALID_ARBITER_OVERRIDES: status_overrides обязан быть списком.")
    else:
        for ent in raw_ov:
            if not isinstance(ent, dict):
                hydration_errors.append("INVALID_ARBITER_OVERRIDE: элемент обязан быть объектом.")
                continue
            cid = str(ent.get("checklist_id") or "")
            ek = cat_items[cid]["evidence_kind"] if cid in cat_items else "code"
            evs = collect_hydrated_evidence(ent, project_root, ek, f"arbiter_override:{cid}", cache, hydration_errors, audited_files=audited_files)
            ov_item: dict[str, Any] = {
                "checklist_id": cid,
                "new_status": ent.get("new_status"),
                "finding_title_ru": clean_redacted_text(ent.get("finding_title_ru")),
                "impact_ru": clean_redacted_text(ent.get("impact_ru")),
                "remediation_ru": clean_redacted_text(ent.get("remediation_ru")),
                "evidence": evs,
            }
            if "severity" in ent:
                ov_item["severity"] = ent["severity"]
            ov_out.append(ov_item)

    ep_out: dict[str, Any] = {}
    raw_ep = compact.get("endpoint_auth_classifications", {})
    if not isinstance(raw_ep, dict):
        hydration_errors.append("INVALID_ENDPOINT_CLASSIFICATIONS: endpoint_auth_classifications обязан быть объектом.")
    else:
        for ep_key, cls_ent in raw_ep.items():
            if not isinstance(cls_ent, dict):
                hydration_errors.append(f"INVALID_GATE02_ENTRY [{ep_key}]: запись обязана быть объектом.")
                continue
            evs = collect_hydrated_evidence(cls_ent, project_root, "code", f"GATE-02:{ep_key}", cache, hydration_errors, audited_files=audited_files)
            ep_out[str(ep_key)] = {
                "classification": cls_ent.get("classification"),
                "justification": clean_redacted_text(cls_ent.get("justification")),
                "evidence": evs,
            }

    disc_leads: list[Any] = []
    raw_dl = compact.get("arbiter_discovered_leads", [])
    if not isinstance(raw_dl, list):
        hydration_errors.append("INVALID_ARBITER_LEADS: arbiter_discovered_leads обязан быть списком.")
    else:
        for ld in raw_dl:
            disc_leads.append({**ld, "hypothesis_ru": clean_redacted_text(ld.get("hypothesis_ru"))} if isinstance(ld, dict) else ld)

    res_out: dict[str, Any] = {}
    raw_res = compact.get("lead_resolutions", {})
    if not isinstance(raw_res, dict):
        hydration_errors.append("INVALID_LEAD_RESOLUTIONS: lead_resolutions обязан быть объектом.")
    else:
        for lid, r_ent in raw_res.items():
            if not isinstance(r_ent, dict):
                hydration_errors.append(f"INVALID_LEAD_RESOLUTION_ENTRY [{lid}]: запись обязана быть объектом.")
                continue
            evs = collect_hydrated_evidence(r_ent, project_root, "code", f"lead_res:{lid}", cache, hydration_errors, audited_files=audited_files)
            res_out[str(lid)] = {
                "resolution": r_ent.get("resolution"),
                "summary_ru": clean_redacted_text(r_ent.get("summary_ru")),
                "evidence": evs,
            }

    if hydration_errors:
        return {"ok": False, "hydration_errors": hydration_errors, "verify": None}

    arbiter_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "discarded_hallucinations": disc_out,
        "status_overrides": ov_out,
        "endpoint_auth_classifications": ep_out,
        "arbiter_discovered_leads": disc_leads,
        "lead_resolutions": res_out,
    }
    verdict_res = verify_full_audit_run(
        run_dir, project_root, catalog_dir, require_tribunal=True, write_verdict=False, arbiter_override=arbiter_payload
    )
    public_verdict = {k: v for k, v in verdict_res.items() if k != "effective_items"}
    if not verdict_res["ok"]:
        return {"ok": False, "hydration_errors": [], "verify": public_verdict}
    atomic_write_json_stdlib(run_dir / "arbiter_review.json", arbiter_payload)
    return {"ok": True, "hydration_errors": [], "verify": public_verdict}
