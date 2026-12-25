"""
Детерминированная гидратация компактных шардов Волны 1 (`hydrate-shard`, `<= 350` строк).

Почему запись выполняется атомарно только при `0` ошибок гидратации (`All-or-Nothing`):
Если один из двух `refs` пункта содержит битый путь или выход за границы файла, частичный список
цитат никогда не попадёт в `shard_results/shard_0k.json`, исключая ложный `PASS` на последующем `verify`.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from backend.core.config import (
    MAX_SOURCE_FILE_BYTES,
    _assert_no_reparse_in_chain,
    _enforce_root_denylist,
    _normalize_win32_extended_local_path,
)

from . import MAX_EVIDENCE_LINE_SPAN, SHARD_IDS, atomic_write_json_stdlib
from .catalog_loader import load_full_catalog
from .evidence_rules import validate_lead_entry, validate_shard_item, verify_single_shard
from .models_and_paths import (
    PEM_BLOCK_RE,
    REDACTED_MARKER,
    _validate_raw_non_empty_local_str,
    is_likely_binary_file,
    open_existing_run_dir,
    read_safe_json_artifact,
    redact_fortress_secrets,
    resolve_safe_repo_file,
)
from .repo_manifest import load_verified_manifest_files

_CONFIG_EXTS: frozenset[str] = frozenset(
    {".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".json", ".lock", ".txt", ".md", ".sh", ".bat", ".cmd", ".service", ".tf", ".env"}
)
_CONFIG_PREFIXES: tuple[str, ...] = ("dockerfile", "caddyfile", ".dockerignore", ".gitignore", "procfile", "nginx")
FileCacheType = dict[str, tuple[str, list[str], dict[int, str]]]


def read_safe_compact_input(raw_compact_path: str | Path, project_root: Path, run_dir: Path) -> dict[str, Any]:
    norm_str = _validate_raw_non_empty_local_str(raw_compact_path, "compact_json")
    abs_path = Path(os.path.abspath(norm_str))
    if not os.path.lexists(abs_path):
        raise ValueError(f"Файл compact_json не найден: {abs_path}")
    _assert_no_reparse_in_chain(abs_path, existing_only=False, label="compact_json")
    resolved = Path(_normalize_win32_extended_local_path(str(abs_path.resolve(strict=False))))
    _enforce_root_denylist(resolved)
    if resolved.is_relative_to(project_root) and not resolved.is_relative_to(run_dir):
        raise ValueError(f"compact_json запрещено размещать внутри проверяемого репозитория вне run_dir: {resolved}")
    return read_safe_json_artifact(abs_path)


def clean_redacted_text(val: Any) -> str:
    return redact_fortress_secrets(val)[0] if isinstance(val, str) else ""


def _infer_ev_kind(rel_file: str, default_kind: str) -> str:
    if default_kind == "config":
        return "config"
    name_low, sfx_low = Path(rel_file).name.lower(), Path(rel_file).suffix.lower()
    return "config" if (sfx_low in _CONFIG_EXTS or name_low.startswith(_CONFIG_PREFIXES)) else "code"


def _load_cached_repo_lines(
    project_root: Path, raw_file: str, cache: FileCacheType, audited_files: frozenset[str] | None = None
) -> tuple[str, list[str], dict[int, str]]:
    fpath = resolve_safe_repo_file(project_root, raw_file, must_exist=True)
    rel_posix = fpath.relative_to(project_root).as_posix()
    if audited_files is not None and rel_posix not in audited_files:
        raise ValueError(f"EVIDENCE_FILE_NOT_IN_MANIFEST: файл {rel_posix} исключён из repo_manifest.json (.gitignore).")
    if rel_posix in cache:
        return cache[rel_posix]
    if fpath.stat().st_size > MAX_SOURCE_FILE_BYTES:
        raise ValueError(f"Файл превышает лимит {MAX_SOURCE_FILE_BYTES} байт: {rel_posix}")
    raw_bytes = fpath.read_bytes()
    if is_likely_binary_file(fpath, raw_bytes):
        raise ValueError(f"Бинарный файл не может использоваться для текстовой цитаты: {rel_posix}")
    full_text = raw_bytes.decode("utf-8", errors="replace")
    disk_lines = full_text.splitlines()
    pem_frags: dict[int, str] = {}
    for m in PEM_BLOCK_RE.finditer(full_text):
        p_start = full_text.count("\n", 0, m.start()) + 1
        for offset, p_line in enumerate(m.group(0).splitlines()):
            pem_frags[p_start + offset] = p_line.strip()
    cache[rel_posix] = (rel_posix, disk_lines, pem_frags)
    return cache[rel_posix]


def hydrate_one_ref(
    ref: Any,
    project_root: Path,
    default_ev_kind: str,
    item_label: str,
    cache: FileCacheType,
    errors: list[str],
    audited_files: frozenset[str] | None = None,
) -> dict[str, Any] | None:
    explicit_kind: str | None = None
    if isinstance(ref, (list, tuple)) and len(ref) in (3, 4):
        raw_file, start_line, end_line = ref[0], ref[1], ref[2]
        explicit_kind = ref[3] if len(ref) == 4 else None
    elif isinstance(ref, dict):
        if ref.get("kind") == "missing_artifact":
            return {"kind": "missing_artifact", "expected_paths": ref.get("expected_paths", []), "detail": clean_redacted_text(ref.get("detail"))}
        raw_file, start_line, end_line = ref.get("file"), ref.get("start_line"), ref.get("end_line")
        explicit_kind = ref.get("kind") if isinstance(ref.get("kind"), str) else None
        if isinstance(ref.get("quote"), str) and ref["quote"].strip():
            ev_k = explicit_kind if explicit_kind in {"code", "config"} else _infer_ev_kind(str(raw_file or ""), default_ev_kind)
            return {"kind": ev_k, "file": raw_file, "start_line": start_line, "end_line": end_line, "quote": clean_redacted_text(ref["quote"])}
    else:
        errors.append(f"INVALID_COMPACT_REF [{item_label}]: ссылка обязана быть [file, start, end] или объектом ({ref!r}).")
        return None

    if not isinstance(raw_file, str) or not raw_file.strip() or type(start_line) is not int or type(end_line) is not int:
        errors.append(f"INVALID_COMPACT_REF_TYPES [{item_label}]: требуются строковый file и int start_line/end_line ({ref!r}).")
        return None
    if explicit_kind is not None and explicit_kind not in {"code", "config"}:
        errors.append(f"INVALID_COMPACT_REF_KIND [{item_label}]: недопустимый kind={explicit_kind!r}.")
        return None

    try:
        rel_posix, disk_lines, pem_frags = _load_cached_repo_lines(project_root, raw_file, cache, audited_files)
    except ValueError as exc:
        errors.append(f"HYDRATE_FILE_ERROR [{item_label}]: {exc}")
        return None

    total = len(disk_lines)
    if total <= 0 or start_line < 1 or end_line < start_line or end_line > total:
        errors.append(f"HYDRATE_LINE_OUT_OF_BOUNDS [{item_label}]: {start_line}..{end_line} вне границ 1..{total} ({rel_posix}).")
        return None
    if (end_line - start_line) > MAX_EVIDENCE_LINE_SPAN:
        errors.append(f"HYDRATE_LINE_SPAN_EXCEEDED [{item_label}]: окно {end_line - start_line} > {MAX_EVIDENCE_LINE_SPAN} ({rel_posix}).")
        return None

    slice_lines, in_pem_run = [], False
    for ln in range(start_line, end_line + 1):
        pfrag = pem_frags.get(ln)
        if pfrag:
            if not in_pem_run:
                slice_lines.append(disk_lines[ln - 1].replace(pfrag, REDACTED_MARKER))
                in_pem_run = True
        else:
            in_pem_run = False
            slice_lines.append(disk_lines[ln - 1])

    redacted_quote, _ = redact_fortress_secrets("\n".join(slice_lines))
    ev_kind = explicit_kind if explicit_kind in {"code", "config"} else _infer_ev_kind(rel_posix, default_ev_kind)
    return {"kind": ev_kind, "file": rel_posix, "start_line": start_line, "end_line": end_line, "quote": redacted_quote}


def collect_hydrated_evidence(
    entry: dict[str, Any],
    project_root: Path,
    default_ev_kind: str,
    item_label: str,
    cache: FileCacheType,
    errors: list[str],
    ref_keys: tuple[str, ...] = ("refs",),
    audited_files: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for rk in ref_keys:
        raw_refs = entry.get(rk)
        if raw_refs is None:
            continue
        if not isinstance(raw_refs, list):
            errors.append(f"INVALID_REFS_LIST [{item_label}]: поле {rk} обязано быть списком.")
            continue
        for r in raw_refs:
            if (hyd := hydrate_one_ref(r, project_root, default_ev_kind, item_label, cache, errors, audited_files)) is not None:
                out.append(hyd)

    raw_missing = entry.get("missing_files")
    if raw_missing is not None:
        if not isinstance(raw_missing, list):
            errors.append(f"INVALID_MISSING_FILES [{item_label}]: missing_files обязан быть списком.")
        elif len(raw_missing) == 2 and isinstance(raw_missing[0], list) and isinstance(raw_missing[1], str):
            out.append({"kind": "missing_artifact", "expected_paths": raw_missing[0], "detail": clean_redacted_text(raw_missing[1])})
        else:
            for m_ent in raw_missing:
                if isinstance(m_ent, dict):
                    out.append({"kind": "missing_artifact", "expected_paths": m_ent.get("expected_paths", []), "detail": clean_redacted_text(m_ent.get("detail"))})
                elif isinstance(m_ent, (list, tuple)) and len(m_ent) == 2 and isinstance(m_ent[0], list) and isinstance(m_ent[1], str):
                    out.append({"kind": "missing_artifact", "expected_paths": m_ent[0], "detail": clean_redacted_text(m_ent[1])})
                else:
                    errors.append(f"INVALID_MISSING_ENTRY [{item_label}]: некорректный формат missing_files ({m_ent!r}).")

    raw_ev = entry.get("evidence")
    if raw_ev is not None:
        if not isinstance(raw_ev, list):
            errors.append(f"INVALID_EVIDENCE_LIST [{item_label}]: поле evidence обязано быть списком.")
        else:
            for ev in raw_ev:
                if (hyd_ev := hydrate_one_ref(ev, project_root, default_ev_kind, item_label, cache, errors, audited_files)) is not None:
                    out.append(hyd_ev)
    return out


def hydrate_compact_shards(
    raw_run_dir: str | Path,
    raw_compact_path: str | Path,
    raw_project_root: str | Path | None = None,
    catalog_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Гидрирует 1 или пакет шардов с диска (`All-or-Nothing` на запись) и запускает `verify_single_shard`."""
    run_dir, project_root = open_existing_run_dir(raw_run_dir, raw_project_root)
    compact = read_safe_compact_input(raw_compact_path, project_root, run_dir)
    inv = read_safe_json_artifact(run_dir / "inventory.json")
    comp_flags = inv.get("component_flags") if isinstance(inv.get("component_flags"), dict) else {}
    catalog = load_full_catalog(catalog_dir)
    cache: FileCacheType = {}
    hydration_errors: list[str] = []

    specs_in: list[tuple[str, dict[str, Any]]] = []
    if isinstance(compact.get("shards"), dict):
        specs_in = [(str(sid), sb if isinstance(sb, dict) else {}) for sid, sb in compact["shards"].items()]
    elif isinstance(compact.get("shards"), list):
        specs_in = [(str(sb.get("shard_id") or "") if isinstance(sb, dict) else "", sb if isinstance(sb, dict) else {}) for sb in compact["shards"]]
    elif isinstance(compact.get("shard_id"), str):
        specs_in = [(compact["shard_id"], compact)]
    else:
        raise ValueError("В compact_json ожидалось поле 'shard_id' или пакет 'shards'.")

    if not specs_in:
        hydration_errors.append("EMPTY_COMPACT_SHARDS: список shards не содержит ни одного шарда.")

    seen_shards: set[str] = set()
    shard_reports: dict[str, dict[str, Any]] = {}
    staged_writes: list[tuple[str, dict[str, Any], str, dict[str, Any]]] = []
    manifest_errs: list[str] = []
    _, audited_files = load_verified_manifest_files(run_dir, project_root, inv, manifest_errs)
    hydration_errors.extend(manifest_errs)

    for shard_id, sbody in specs_in:
        if shard_id not in SHARD_IDS:
            hydration_errors.append(f"UNKNOWN_SHARD_ID [{shard_id}]: ожидался один из {SHARD_IDS}.")
            continue
        if shard_id in seen_shards:
            hydration_errors.append(f"DUPLICATE_SHARD_ID_IN_BUNDLE [{shard_id}]: повтор шарда в одном пакете.")
            continue
        seen_shards.add(shard_id)

        raw_items = sbody.get("items")
        if not isinstance(raw_items, list):
            hydration_errors.append(f"INVALID_COMPACT_ITEMS [{shard_id}]: поле items обязано быть списком.")
            continue

        local_h_errs: list[str] = []
        cat_list = catalog["shards"][shard_id]["items"]
        expected_by_id = {it["id"]: it for it in cat_list}
        hydrated_by_id: dict[str, dict[str, Any]] = {}

        for raw_it in raw_items:
            if not isinstance(raw_it, dict) or not isinstance(raw_it.get("id"), str):
                local_h_errs.append(f"INVALID_COMPACT_ITEM [{shard_id}]: элемент обязан быть объектом со строковым id.")
                continue
            cid = raw_it["id"].strip()
            if cid not in expected_by_id or cid in hydrated_by_id:
                local_h_errs.append(f"UNEXPECTED_OR_DUPLICATE_SHARD_ITEM [{shard_id}]: id={cid!r}.")
                continue
            cmeta = expected_by_id[cid]
            status = raw_it.get("status")
            ev_items = collect_hydrated_evidence(raw_it, project_root, cmeta["evidence_kind"], cid, cache, local_h_errs, audited_files=audited_files)
            na_ov_items = collect_hydrated_evidence(
                {"refs": raw_it.get("na_override_refs"), "evidence": raw_it.get("na_override_evidence")},
                project_root, cmeta["evidence_kind"], cid, cache, local_h_errs, audited_files=audited_files,
            )
            if status == "NA" and ev_items and not na_ov_items:
                na_ov_items, ev_items = ev_items, []
            hydrated_by_id[cid] = {
                "id": cid, "status": status, "severity": raw_it.get("severity") or cmeta["severity_default"],
                "finding_title_ru": clean_redacted_text(raw_it.get("finding_title_ru")),
                "impact_ru": clean_redacted_text(raw_it.get("impact_ru")),
                "remediation_ru": clean_redacted_text(raw_it.get("remediation_ru")),
                "na_reason_ru": clean_redacted_text(raw_it.get("na_reason_ru") or raw_it.get("reason_ru")),
                "na_override_evidence": na_ov_items, "evidence": ev_items,
            }

        ordered_items = [hydrated_by_id[it["id"]] for it in cat_list if it["id"] in hydrated_by_id]
        raw_leads = sbody.get("leads", [])
        if not isinstance(raw_leads, list):
            local_h_errs.append(f"INVALID_COMPACT_LEADS [{shard_id}]: поле leads обязано быть списком.")
            raw_leads = []
        clean_leads = [
            ({**ld, "from_shard": ld.get("from_shard") or shard_id, "hypothesis_ru": clean_redacted_text(ld.get("hypothesis_ru"))} if isinstance(ld, dict) else ld)
            for ld in raw_leads
        ]

        hydration_errors.extend(local_h_errs)
        mem_errs = [*manifest_errs, *local_h_errs]
        valid_cnt = 0
        for hit in ordered_items:
            it_errs = validate_shard_item(hit, expected_by_id[hit["id"]], project_root, comp_flags, audited_files)
            mem_errs.extend(it_errs)
            if not it_errs:
                valid_cnt += 1
        miss = sorted(set(expected_by_id.keys()) - set(hydrated_by_id.keys()))
        if miss:
            mem_errs.append(f"MISSING_SHARD_ITEMS [{shard_id}]: не проверены пункты {miss}.")
        seen_l: set[str] = set()
        for ld in clean_leads:
            mem_errs.extend(validate_lead_entry(ld, shard_id, project_root, catalog["items_by_id"], seen_l, audited_files))

        shard_reports[shard_id] = {
            "ok": len(mem_errs) == 0, "shard_id": shard_id, "expected_items": len(expected_by_id),
            "valid_items": valid_cnt, "leads_count": len(clean_leads), "errors": mem_errs,
        }
        if not mem_errs:
            staged_writes.append(
                (shard_id, {"shard_id": shard_id, "items": ordered_items}, shard_id.split("_")[1], {"shard_id": shard_id, "leads": clean_leads})
            )

    bundle_ok = (not hydration_errors) and bool(staged_writes) and (len(staged_writes) == len(specs_in)) and all(r["ok"] for r in shard_reports.values())
    if bundle_ok:
        for shard_id, shard_payload, shard_num, leads_payload in staged_writes:
            atomic_write_json_stdlib(run_dir / "shard_results" / f"{shard_id}.json", shard_payload)
            atomic_write_json_stdlib(run_dir / "cross_leads" / f"leads_{shard_num}.json", leads_payload)
            shard_reports[shard_id] = verify_single_shard(run_dir, shard_id, project_root, catalog_dir)
        bundle_ok = all(r["ok"] for r in shard_reports.values())

    return {"ok": bundle_ok, "hydrated_shards": list(shard_reports.keys()), "hydration_errors": hydration_errors, "shards": shard_reports}
