"""
Машинный валидатор доказательств одного пункта каталога и `100% read-only` самопроверка шарда (`verify-shard`).
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from backend.core.config import MAX_SOURCE_FILE_BYTES

from . import MAX_EVIDENCE_LINE_SPAN, SHARD_IDS, VALID_SEVERITIES, VALID_STATUSES
from .catalog_loader import load_full_catalog
from .models_and_paths import (
    PEM_BLOCK_RE,
    REDACTED_MARKER,
    has_substantial_quote_content,
    is_doc_only_evidence_list,
    is_likely_binary_file,
    normalize_code_quote,
    open_existing_run_dir,
    read_safe_json_artifact,
    redact_fortress_secrets,
    resolve_safe_repo_file,
)
from .repo_manifest import load_verified_manifest_files

_CODE_CFG = frozenset({"code", "config"})
_CODE_CFG_MISS = frozenset({"code", "config", "missing_artifact"})
ALLOWED_EVIDENCE_BY_KIND_AND_STATUS: dict[tuple[str, str], frozenset[str]] = {
    ("code", "PASS"): _CODE_CFG, ("code", "FAIL"): _CODE_CFG_MISS, ("code", "NA"): _CODE_CFG_MISS,
    ("config", "PASS"): _CODE_CFG, ("config", "FAIL"): _CODE_CFG_MISS, ("config", "NA"): _CODE_CFG_MISS,
    ("vps_or_config", "PASS"): _CODE_CFG, ("vps_or_config", "FAIL"): _CODE_CFG_MISS,
    ("vps_or_config", "NA"): _CODE_CFG_MISS, ("vps_or_config", "NEEDS_VPS"): _CODE_CFG_MISS,
    ("vps_only", "FAIL"): _CODE_CFG_MISS, ("vps_only", "NA"): _CODE_CFG_MISS, ("vps_only", "NEEDS_VPS"): _CODE_CFG_MISS,
}
_SHARD_LEAD_ID_RE = re.compile(r"^L-(\d{2})-\d{2,3}$")
_ARBITER_LEAD_ID_RE = re.compile(r"^L-(?:ARB|\d{2})-\d{2,3}$")


def _check_no_raw_secret(text: str, field_label: str, item_id: str, errors: list[str]) -> None:
    if text and redact_fortress_secrets(text)[1]:
        errors.append(f"UNREDACTED_SECRET_IN_EVIDENCE [{item_id}]: обнаружен незамаскированный секрет в {field_label}.")


def _read_repo_text_lines(fpath: Path, rel_label: str) -> tuple[str, list[str]]:
    if fpath.stat().st_size > MAX_SOURCE_FILE_BYTES:
        raise ValueError(f"Файл превышает лимит {MAX_SOURCE_FILE_BYTES} байт: {rel_label}")
    raw_bytes = fpath.read_bytes()
    if is_likely_binary_file(fpath, raw_bytes):
        raise ValueError(f"Бинарный файл не может использоваться для текстовой цитаты: {rel_label}")
    text = raw_bytes.decode("utf-8", errors="replace")
    return text, text.splitlines()


def validate_evidence_entry(
    ev: Any,
    project_root: Path,
    item_id: str,
    allowed_kinds: frozenset[str],
    audited_files: frozenset[str] | None = None,
) -> list[str]:
    """Сверяет единицу доказательства (`code`, `config`, `missing_artifact`) с реальным диском `project_root`."""
    if not isinstance(ev, dict):
        return [f"INVALID_EVIDENCE_OBJECT [{item_id}]: элемент evidence обязан быть JSON-объектом."]
    ev_kind = ev.get("kind")
    if not isinstance(ev_kind, str) or ev_kind not in allowed_kinds:
        if ev_kind == "missing_artifact" and "missing_artifact" not in allowed_kinds:
            return [f"MISSING_ARTIFACT_FORBIDDEN_ON_PASS [{item_id}]: missing_artifact запрещён для статуса PASS."]
        return [f"DISALLOWED_EVIDENCE_KIND [{item_id}]: kind={ev_kind!r} не разрешён (допустимы {sorted(allowed_kinds)})."]

    errors: list[str] = []
    if ev_kind == "missing_artifact":
        exp_paths, detail = ev.get("expected_paths"), ev.get("detail")
        if not isinstance(exp_paths, list) or not exp_paths or not all(isinstance(p, str) and p.strip() for p in exp_paths):
            return [f"INVALID_MISSING_ARTIFACT [{item_id}]: expected_paths обязан быть непустым списком строк."]
        if not isinstance(detail, str) or not detail.strip():
            errors.append(f"INVALID_MISSING_ARTIFACT [{item_id}]: поле detail обязано быть непустой строкой.")
        else:
            _check_no_raw_secret(detail, "evidence.detail", item_id, errors)
        for raw_rel in exp_paths:
            try:
                cand = resolve_safe_repo_file(project_root, raw_rel, must_exist=False)
                if os.path.lexists(cand):
                    errors.append(f"MISSING_ARTIFACT_ACTUALLY_EXISTS [{item_id}]: заявленный отсутствующим путь существует ({raw_rel}).")
            except ValueError as exc:
                errors.append(f"UNSAFE_EXPECTED_PATH [{item_id}]: {exc}")
        return errors

    raw_file, start_line, end_line, quote = ev.get("file"), ev.get("start_line"), ev.get("end_line"), ev.get("quote")
    if not isinstance(raw_file, str) or not raw_file.strip():
        return [f"INVALID_EVIDENCE_FILE [{item_id}]: поле file обязано быть непустой строкой."]
    if type(start_line) is not int or type(end_line) is not int:
        return [f"INVALID_LINE_TYPES [{item_id}]: start_line и end_line обязаны быть строго int (не bool)."]
    if not isinstance(quote, str) or not quote.strip():
        return [f"EMPTY_EVIDENCE_QUOTE [{item_id}]: поле quote не может быть пустым."]

    redacted_quote, had_secret = redact_fortress_secrets(quote)
    if had_secret:
        return [f"UNREDACTED_SECRET_IN_EVIDENCE [{item_id}]: сырой секрет в quote файла {raw_file}."]

    try:
        fpath = resolve_safe_repo_file(project_root, raw_file, must_exist=True)
        rel_posix = fpath.relative_to(project_root).as_posix()
        if audited_files is not None and rel_posix not in audited_files:
            return [f"EVIDENCE_FILE_NOT_IN_MANIFEST [{item_id}]: файл {rel_posix} исключён из repo_manifest.json (.gitignore)."]
        full_text, disk_lines = _read_repo_text_lines(fpath, raw_file)
    except ValueError as exc:
        return [f"EVIDENCE_FILE_ERROR [{item_id}]: {exc}"]

    total_lines = len(disk_lines)
    if total_lines <= 0 or start_line < 1 or end_line < start_line or end_line > total_lines:
        return [f"INVALID_EVIDENCE_LINE_RANGE (LINE_RANGE_OUT_OF_BOUNDS) [{item_id}]: диапазон {start_line}..{end_line} вне границ 1..{total_lines} ({raw_file})."]
    if (end_line - start_line) > MAX_EVIDENCE_LINE_SPAN:
        return [f"INVALID_EVIDENCE_LINE_RANGE (LINE_SPAN_EXCEEDED) [{item_id}]: окно {end_line - start_line} > {MAX_EVIDENCE_LINE_SPAN} строк ({raw_file})."]

    pem_line_fragments: dict[int, str] = {}
    for m in PEM_BLOCK_RE.finditer(full_text):
        p_start = full_text.count("\n", 0, m.start()) + 1
        for offset, p_line in enumerate(m.group(0).splitlines()):
            pem_line_fragments[p_start + offset] = p_line.strip()
    overlapping_pem = [pem_line_fragments[ln] for ln in range(start_line, end_line + 1) if ln in pem_line_fragments and pem_line_fragments[ln]]
    if overlapping_pem:
        quote_rems = [ql.replace(REDACTED_MARKER, "").strip() for ql in quote.splitlines()]
        if REDACTED_MARKER not in quote or any(
            (pfrag in quote) or any(len(qr) >= 4 and qr in pfrag for qr in quote_rems if qr)
            for pfrag in overlapping_pem
        ):
            return [f"UNREDACTED_SECRET_IN_EVIDENCE [{item_id}]: цитата пересекается с PEM-блоком и содержит сырые строки ключа ({raw_file}:{start_line}-{end_line})."]

    slice_lines, in_pem_run = [], False
    for ln in range(start_line, end_line + 1):
        pfrag = pem_line_fragments.get(ln)
        if pfrag:
            if not in_pem_run:
                slice_lines.append(disk_lines[ln - 1].replace(pfrag, REDACTED_MARKER))
                in_pem_run = True
        else:
            in_pem_run = False
            slice_lines.append(disk_lines[ln - 1])
    redacted_slice, _ = redact_fortress_secrets("\n".join(slice_lines))
    redacted_full, _ = redact_fortress_secrets(full_text)
    full_total_non_ws = sum(1 for ch in redacted_full if not ch.isspace())
    full_ctx_non_ws = sum(1 for ch in redacted_full.replace("<REDACTED_SECRET>", "") if not ch.isspace())

    norm_quote, norm_slice = normalize_code_quote(redacted_quote), normalize_code_quote(redacted_slice)
    if not has_substantial_quote_content(norm_quote, full_ctx_non_ws, full_total_non_ws):
        errors.append(f"INSUBSTANTIAL_EVIDENCE_QUOTE [{item_id}]: цитата слишком коротка или не содержит контекста ({raw_file}).")
    elif norm_quote not in norm_slice:
        errors.append(f"EVIDENCE_QUOTE_MISMATCH [{item_id}]: цитата не совпадает с диском {raw_file}:{start_line}-{end_line}.")
    return errors


def validate_shard_item(
    item: Any,
    cat_item: dict[str, Any],
    project_root: Path,
    component_flags: dict[str, bool],
    audited_files: frozenset[str] | None = None,
) -> list[str]:
    """Проверяет один пункт `shard_0k.json` против схемы, матрицы `evidence_kind` и файлов проекта."""
    item_id = cat_item["id"]
    if not isinstance(item, dict):
        return [f"INVALID_ITEM_OBJECT [{item_id}]: запись шарда обязана быть объектом."]
    status = item.get("status")
    if not isinstance(status, str) or status not in VALID_STATUSES:
        return [f"INVALID_STATUS [{item_id}]: недопустимый status={status!r}."]

    cat_ev_kind = cat_item["evidence_kind"]
    allowed_ev_kinds = ALLOWED_EVIDENCE_BY_KIND_AND_STATUS.get((cat_ev_kind, status))
    if allowed_ev_kinds is None:
        if status == "NEEDS_VPS":
            return [f"NEEDS_VPS_FORBIDDEN_ON_LOCAL_ITEM [{item_id}]: NEEDS_VPS запрещён для evidence_kind={cat_ev_kind!r}."]
        return [f"VPS_ONLY_CANNOT_PASS_LOCALLY [{item_id}]: пункт vps_only не может получить PASS без снимка живой VPS."]

    errors: list[str] = []
    sev = item.get("severity", cat_item["severity_default"])
    if not isinstance(sev, str) or sev not in VALID_SEVERITIES:
        errors.append(f"INVALID_SEVERITY [{item_id}]: недопустимый severity={sev!r}.")

    for text_key in ("finding_title_ru", "impact_ru", "remediation_ru", "na_reason_ru"):
        raw_val = item.get(text_key, "")
        if raw_val is not None and not isinstance(raw_val, str):
            errors.append(f"INVALID_TEXT_FIELD [{item_id}]: поле {text_key} должно быть строкой.")
        elif isinstance(raw_val, str):
            _check_no_raw_secret(raw_val, text_key, item_id, errors)

    ev_list = item.get("evidence")
    if not isinstance(ev_list, list):
        return [*errors, f"INVALID_EVIDENCE_LIST [{item_id}]: поле evidence обязано быть списком."]

    if status == "PASS":
        if not ev_list:
            errors.append(f"EMPTY_EVIDENCE_ON_PASS [{item_id}]: статус PASS требует хотя бы одного доказательства с диска.")
        elif cat_ev_kind == "code" and is_doc_only_evidence_list(ev_list):
            errors.append(f"DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS [{item_id}]: для пункта code запрещено подтверждать PASS только файлами документации (.md/.rst).")
        for ev in ev_list:
            errors.extend(validate_evidence_entry(ev, project_root, item_id, allowed_ev_kinds, audited_files))
    elif status == "FAIL":
        for req_k in ("finding_title_ru", "impact_ru", "remediation_ru"):
            if not isinstance(item.get(req_k), str) or not item[req_k].strip():
                errors.append(f"MISSING_FAIL_DETAILS [{item_id}]: для статуса FAIL обязательно непустое поле {req_k}.")
        if not ev_list:
            errors.append(f"EMPTY_EVIDENCE_ON_FAIL [{item_id}]: статус FAIL требует проверяемого доказательства.")
        for ev in ev_list:
            errors.extend(validate_evidence_entry(ev, project_root, item_id, allowed_ev_kinds, audited_files))
    elif status == "NA":
        na_reason = item.get("na_reason_ru")
        if not isinstance(na_reason, str) or len(na_reason.strip()) < 5:
            errors.append(f"MISSING_NA_REASON [{item_id}]: для статуса NA обязательно содержательное поле na_reason_ru.")
        na_ov = item.get("na_override_evidence", [])
        if not isinstance(na_ov, list):
            errors.append(f"INVALID_NA_OVERRIDE_LIST [{item_id}]: na_override_evidence обязан быть списком.")
            na_ov = []
        comp_flag = cat_item.get("component_flag")
        combined_ev = list(na_ov) + list(ev_list)
        if (comp_flag is None or bool(component_flags.get(comp_flag, False))) and not combined_ev:
            errors.append(f"NA_OVERRIDE_EVIDENCE_REQUIRED [{item_id}]: компонент активен/общий (flag={comp_flag!r}), для NA нужно доказательство с диска.")
        for ev in combined_ev:
            errors.extend(validate_evidence_entry(ev, project_root, item_id, allowed_ev_kinds, audited_files))
    elif status == "NEEDS_VPS":
        for ev in ev_list:
            errors.extend(validate_evidence_entry(ev, project_root, item_id, allowed_ev_kinds, audited_files))
    return errors


def validate_lead_entry(
    lead: Any,
    expected_shard_id: str | None,
    project_root: Path,
    catalog_items: dict[str, dict[str, Any]],
    seen_lead_ids: set[str],
    audited_files: frozenset[str] | None = None,
) -> list[str]:
    """Проверяет междоменную наводку `[LEAD]` в `leads_0k.json` или `arbiter_discovered_leads`."""
    if not isinstance(lead, dict) or not isinstance(lead.get("lead_id"), str) or not lead["lead_id"].strip():
        return ["INVALID_LEAD_OBJECT: пустой lead_id или не объект."]
    lead_id = lead["lead_id"].strip()
    if expected_shard_id is not None:
        shard_num = expected_shard_id.split("_")[1]
        m = _SHARD_LEAD_ID_RE.fullmatch(lead_id)
        if not m or m.group(1) != shard_num:
            return [f"INVALID_LEAD_ID_PREFIX [{lead_id}]: ожидался формат L-{shard_num}-XX для {expected_shard_id}."]
        if lead.get("from_shard") != expected_shard_id:
            return [f"LEAD_SHARD_MISMATCH [{lead_id}]: from_shard={lead.get('from_shard')!r} != {expected_shard_id!r}."]
    elif not _ARBITER_LEAD_ID_RE.fullmatch(lead_id):
        return [f"INVALID_ARBITER_LEAD_ID [{lead_id}]: ожидался формат L-ARB-XX или L-NN-XX."]

    if lead_id in seen_lead_ids:
        return [f"DUPLICATE_LEAD_ID [{lead_id}]: дублирующийся идентификатор наводки."]
    seen_lead_ids.add(lead_id)

    errors: list[str] = []
    if not isinstance(lead.get("target"), str) or not lead["target"].strip():
        errors.append(f"INVALID_LEAD_TARGET [{lead_id}]: пустое поле target.")
    if not isinstance(lead.get("checklist_id"), str) or lead["checklist_id"] not in catalog_items:
        errors.append(f"UNKNOWN_LEAD_CHECKLIST_ID [{lead_id}]: пункт {lead.get('checklist_id')!r} отсутствует в каталоге 352 ID.")
    hyp = lead.get("hypothesis_ru")
    if not isinstance(hyp, str) or not hyp.strip():
        errors.append(f"EMPTY_LEAD_HYPOTHESIS [{lead_id}]: пустое поле hypothesis_ru.")
    else:
        _check_no_raw_secret(hyp, "lead.hypothesis_ru", lead_id, errors)

    src_file, src_line = lead.get("source_file"), lead.get("source_line")
    if not isinstance(src_file, str) or not src_file.strip() or type(src_line) is not int:
        return [*errors, f"INVALID_LEAD_SOURCE [{lead_id}]: требуются строковый source_file и целочисленный source_line."]
    try:
        fpath = resolve_safe_repo_file(project_root, src_file, must_exist=True)
        rel_posix = fpath.relative_to(project_root).as_posix()
        if audited_files is not None and rel_posix not in audited_files:
            errors.append(f"EVIDENCE_FILE_NOT_IN_MANIFEST [{lead_id}]: файл {rel_posix} исключён из repo_manifest.json (.gitignore).")
        else:
            _, lines = _read_repo_text_lines(fpath, src_file)
            if src_line < 1 or src_line > max(1, len(lines)):
                errors.append(f"LEAD_LINE_OUT_OF_BOUNDS [{lead_id}]: строка {src_line} вне файла {src_file} (1..{len(lines)}).")
    except ValueError as exc:
        errors.append(f"LEAD_SOURCE_ERROR [{lead_id}]: {exc}")
    return errors


def verify_single_shard(
    raw_run_dir: str | Path,
    shard_id: str,
    raw_project_root: str | Path | None = None,
    catalog_dir: str | Path | None = None,
) -> dict[str, Any]:
    """`100% read-only` самопроверка одного шарда Волны 1 (`0` `mkdir`, `0` `icacls`)."""
    if shard_id not in SHARD_IDS:
        raise ValueError(f"Неизвестный shard_id={shard_id!r} (ожидался один из {SHARD_IDS}).")
    run_dir, project_root = open_existing_run_dir(raw_run_dir, raw_project_root)
    inv = read_safe_json_artifact(run_dir / "inventory.json")
    catalog = load_full_catalog(catalog_dir)
    errors: list[str] = []

    _, audited_files = load_verified_manifest_files(run_dir, project_root, inv, errors)

    expected_by_id = {it["id"]: it for it in catalog["shards"][shard_id]["items"]}
    comp_flags = inv.get("component_flags") if isinstance(inv.get("component_flags"), dict) else {}
    checked_count = 0
    try:
        shard_data = read_safe_json_artifact(run_dir / "shard_results" / f"{shard_id}.json")
        if shard_data.get("shard_id") != shard_id or not isinstance(shard_data.get("items"), list):
            errors.append(f"SHARD_HEADER_INVALID [{shard_id}]: некорректный shard_id или список items.")
        else:
            seen_ids: set[str] = set()
            for raw_item in shard_data["items"]:
                iid = raw_item.get("id") if isinstance(raw_item, dict) else None
                if not isinstance(iid, str) or iid not in expected_by_id or iid in seen_ids:
                    errors.append(f"UNEXPECTED_OR_DUPLICATE_SHARD_ITEM [{shard_id}]: id={iid!r}.")
                    continue
                seen_ids.add(iid)
                item_errs = validate_shard_item(raw_item, expected_by_id[iid], project_root, comp_flags, audited_files)
                errors.extend(item_errs)
                if not item_errs:
                    checked_count += 1
            missing = sorted(set(expected_by_id.keys()) - seen_ids)
            if missing:
                errors.append(f"MISSING_SHARD_ITEMS [{shard_id}]: не проверены пункты {missing}.")
    except ValueError as exc:
        errors.append(f"SHARD_RESULT_MISSING_OR_INVALID [{shard_id}]: {exc}")

    shard_num = shard_id.split("_")[1]
    leads_count = 0
    try:
        leads_data = read_safe_json_artifact(run_dir / "cross_leads" / f"leads_{shard_num}.json")
        if leads_data.get("shard_id") != shard_id or not isinstance(leads_data.get("leads"), list):
            errors.append(f"LEADS_HEADER_INVALID [{shard_id}]: некорректный shard_id или список leads.")
        else:
            seen_leads: set[str] = set()
            for ld in leads_data["leads"]:
                errors.extend(validate_lead_entry(ld, shard_id, project_root, catalog["items_by_id"], seen_leads, audited_files))
            leads_count = len(leads_data["leads"])
    except ValueError as exc:
        errors.append(f"CROSS_LEADS_MISSING_OR_INVALID [{shard_id}]: {exc}")

    return {
        "ok": len(errors) == 0, "shard_id": shard_id, "expected_items": len(expected_by_id),
        "valid_items": checked_count, "leads_count": leads_count, "errors": errors,
    }
