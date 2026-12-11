"""
Хранилище архитектурных заметок (нормализация URI, авто-миграция, штампы устаревания, provenance, TTL).
DAG: `models/schema -> telemetry_store -> note_telemetry_store -> repository / queries`.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from backend.core.models import _collapse_safe_rel_segments, redact_inline_secrets, sanitize_untrusted_doc_tags, to_project_rel_path
from backend.storage.schema import begin_immediate_transaction, open_sqlite_connection, utc_now_iso
from backend.storage.telemetry_store import (
    MAX_TELEMETRY_BUFFER_ENTRIES, get_telemetry_db_path,
    record_capsule_edits_and_score, record_capsule_pack, record_capsule_read,
)

ALLOWED_NOTE_PROVENANCE: frozenset[str] = frozenset({"human", "agent", "auto"})
ALLOWED_NOTE_RISK_LEVELS: frozenset[str] = frozenset({"", "low", "medium", "critical"})
MAX_NOTE_SUMMARY_CHARS: int = 2000
MAX_NOTE_TTL_DAYS: int = 3650
_LINE_ANCHOR_RE = re.compile(r"^L\d+(?:-L?\d+)?$", re.IGNORECASE)
_CODE_SCHEMES: tuple[str, ...] = ("py", "ts", "js")
_EXT_TO_SCHEME: dict[str, str] = {".py": "py", ".ts": "ts", ".tsx": "ts", ".js": "js", ".jsx": "js", ".cjs": "js", ".mjs": "js"}


def _get_field(row: Any, key: str, default: Any = None) -> Any:
    if row is None:
        return default
    if isinstance(row, dict):
        return row.get(key, default)
    return (row[key] if key in row.keys() else default) if isinstance(row, sqlite3.Row) else getattr(row, key, default)


def normalize_note_target_uri(target_uri: str) -> str:
    """Канонизирует устаревшую схему `domain://<x>` в `c3://domain/<x>`, оставляя остальные URI без изменений."""
    cleaned = str(target_uri or "").strip()
    if cleaned.lower().startswith("domain://") and (tail := cleaned[9:].lstrip("/")):
        return f"c3://domain/{tail}"
    return cleaned


def sanitize_note_summary(summary_ru: str, max_len: int = MAX_NOTE_SUMMARY_CHARS) -> str:
    """Маскирует секреты, вырезает теги `<untrusted_code_doc>`, схлопывает переносы строк и обрезает до `max_len`."""
    if not summary_ru:
        return ""
    redacted, _ = redact_inline_secrets(summary_ru)
    collapsed = " ".join(sanitize_untrusted_doc_tags(redacted).split())
    return collapsed[:max_len].rstrip() if (max_len > 0 and len(collapsed) > max_len) else collapsed


def _split_anchor(text: str) -> tuple[str, str]:
    if "#" not in text:
        return text, ""
    path_part, raw_anchor = text.split("#", 1)
    anchor = raw_anchor.strip()
    return (path_part, "") if (not anchor or _LINE_ANCHOR_RE.fullmatch(anchor)) else (path_part, anchor)


def _validate_safe_rel_uri_path(path_part: str) -> str:
    """Отклоняет пустой путь, NUL, абсолютные/UNC пути и двоеточия ДО сворачивания сегментов."""
    raw = str(path_part or "").strip()
    if not raw or "\x00" in raw or raw.startswith(("/", "\\")) or ":" in raw:
        raise ValueError(f"Некорректный или небезопасный путь target_uri: {path_part!r}")
    collapsed = _collapse_safe_rel_segments(raw)
    if not collapsed:
        raise ValueError(f"Путь target_uri пуст или выходит за корень проекта: {path_part!r}")
    return collapsed


def _suggest_closest_uris(
    conn: sqlite3.Connection, project_id: str, canonical_uri: str, clean_rel: str = "", anchor: str = ""
) -> list[str]:
    esc = lambda s: s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    scheme = canonical_uri.split("://", 1)[0].lower() if "://" in canonical_uri else ""
    if scheme and scheme not in _CODE_SCHEMES:
        prefix = "c3://domain/" if canonical_uri.startswith("c3://domain/") else f"{scheme}://"
        rows = conn.execute("SELECT uri FROM nodes WHERE project_id = ? AND uri LIKE ? ESCAPE '\\' ORDER BY uri ASC LIMIT 200", (project_id, esc(prefix) + "%")).fetchall()
        t_parts = [p for p in canonical_uri.split("/") if p]
        t_set = set(t_parts)

        def _score(cand: str) -> tuple[int, int, int, str]:
            c_parts = [p for p in cand.split("/") if p]
            common = next((i for i, (a, b) in enumerate(zip(t_parts, c_parts)) if a != b), min(len(t_parts), len(c_parts)))
            return (-common, -len(t_set.intersection(c_parts)), abs(len(cand) - len(canonical_uri)), cand)

        return sorted(dict.fromkeys(str(r["uri"]) for r in rows), key=_score)[:3]

    found: list[str] = []
    if anchor:
        file_uri = canonical_uri.split("#", 1)[0]
        rows = conn.execute(
            "SELECT uri FROM nodes WHERE project_id = ? AND (uri = ? OR uri LIKE ? ESCAPE '\\') ORDER BY CASE WHEN uri = ? THEN 1 ELSE 0 END, uri ASC LIMIT 20",
            (project_id, file_uri, esc(file_uri) + "#%", file_uri),
        ).fetchall()
        found.extend(str(r["uri"]) for r in rows)
    probes = [((ls := clean_rel.rsplit("/", 1)[-1]), f"%/{esc(ls)}")] if clean_rel else []
    if "/" in clean_rel:
        probes.append(((par := clean_rel.rsplit("/", 1)[0]), f"{esc(par)}/%"))
    for exact_rp, like_rp in probes:
        if len(found) >= 3:
            break
        rows = conn.execute(
            "SELECT uri FROM nodes WHERE project_id = ? AND node_type IN ('File', 'DomainModule') AND (rel_path = ? OR rel_path LIKE ? ESCAPE '\\') ORDER BY uri ASC LIMIT 20",
            (project_id, exact_rp, like_rp),
        ).fetchall()
        found.extend(str(r["uri"]) for r in rows)
    return list(dict.fromkeys(found))[:3]


def _scheme_for_file_ext(last_seg: str, raw_target_uri: str) -> str:
    ext = ("." + last_seg.rsplit(".", 1)[-1].lower()) if "." in last_seg else ""
    inferred = _EXT_TO_SCHEME.get(ext, "")
    if not inferred:
        raise ValueError(f"Неподдерживаемое расширение файла в target_uri: {raw_target_uri!r}")
    return inferred


def resolve_note_target_uri(
    db_path: Path, project_id: str, raw_target_uri: str, project_root: Path | None = None
) -> tuple[str, bool, list[str]]:
    """Канонизирует `raw_target_uri` (ветки A/B/C), проверяет наличие в `nodes` (без `#symbol -> File`) и даёт подсказки."""
    cleaned = str(raw_target_uri or "").strip()
    if not cleaned or "\x00" in cleaned:
        raise ValueError("Параметр target_uri не может быть пустым или содержать нулевые байты.")
    norm = normalize_note_target_uri(cleaned)
    with closing(open_sqlite_connection(db_path)) as conn:
        if "://" in norm:
            scheme, rest = norm.split("://", 1)[0].lower(), norm.split("://", 1)[1]
            if scheme in _CODE_SCHEMES:
                path_part, anchor = _split_anchor(rest)
                clean_rel = _validate_safe_rel_uri_path(path_part)
                canonical = f"{scheme}://{clean_rel}#{anchor}" if anchor else f"{scheme}://{clean_rel}"
                if conn.execute("SELECT 1 FROM nodes WHERE project_id = ? AND uri = ? LIMIT 1", (project_id, canonical)).fetchone():
                    return canonical, True, []
                return canonical, False, _suggest_closest_uris(conn, project_id, canonical, clean_rel, anchor)
            if scheme != "file":
                if conn.execute("SELECT 1 FROM nodes WHERE project_id = ? AND uri = ? LIMIT 1", (project_id, norm)).fetchone():
                    return norm, True, []
                return norm, False, _suggest_closest_uris(conn, project_id, norm)

        # Ветка B: сырой путь без схемы или `file://`
        path_part, anchor = _split_anchor(norm)
        if project_root is not None:
            clean_rel = to_project_rel_path(path_part, project_root)
            if not clean_rel or ":" in clean_rel or "\x00" in clean_rel:
                raise ValueError(f"Путь target_uri некорректен или выходит за корень проекта: {raw_target_uri!r}")
        else:
            clean_rel = _validate_safe_rel_uri_path(path_part)
        last_seg = clean_rel.rsplit("/", 1)[-1]
        suffix = f"#{anchor}" if anchor else ""
        cands = tuple(f"{sc}://{clean_rel}{suffix}" for sc in _CODE_SCHEMES)
        row = conn.execute("SELECT uri FROM nodes WHERE project_id = ? AND uri IN (?, ?, ?) ORDER BY uri ASC LIMIT 1", (project_id, *cands)).fetchone()
        if row:
            return str(row["uri"]), True, []
        if anchor:
            canonical = f"{_scheme_for_file_ext(last_seg, raw_target_uri)}://{clean_rel}#{anchor}"
            return canonical, False, _suggest_closest_uris(conn, project_id, canonical, clean_rel, anchor)
        domain_cand = f"c3://domain/{clean_rel}"
        dom_row = conn.execute(
            "SELECT uri FROM nodes WHERE project_id = ? AND node_type = 'DomainModule' AND (rel_path = ? OR uri = ?) "
            "ORDER BY CASE WHEN uri = ? THEN 0 ELSE 1 END, uri ASC LIMIT 1",
            (project_id, clean_rel, domain_cand, domain_cand),
        ).fetchone()
        if dom_row:
            return str(dom_row["uri"]), True, []
        canonical = f"{_scheme_for_file_ext(last_seg, raw_target_uri)}://{clean_rel}" if "." in last_seg else domain_cand
        return canonical, False, _suggest_closest_uris(conn, project_id, canonical, clean_rel)


def migrate_raw_note_paths_in_conn(conn: sqlite3.Connection, project_id: str, nodes: list[Any]) -> int:
    """Атомарно переносит сырые файловые пути в `architectural_notes` на канонические URI `File`-узлов."""
    file_rel_to_uri: dict[str, str] = {}
    for nd in nodes:
        raw_nt = _get_field(nd, "node_type", "")
        if (raw_nt.value if hasattr(raw_nt, "value") else str(raw_nt)) == "File":
            rp, uri = _collapse_safe_rel_segments(str(_get_field(nd, "rel_path", "") or "")), str(_get_field(nd, "uri", "") or "")
            if rp and uri:
                file_rel_to_uri[rp] = uri
    if not file_rel_to_uri:
        return 0
    migrated = 0
    for r in conn.execute("SELECT target_uri FROM architectural_notes WHERE project_id = ? AND target_uri NOT LIKE '%://%'", (project_id,)).fetchall():
        raw_uri = str(r["target_uri"])
        path_part, anchor = _split_anchor(raw_uri)
        if anchor or "\x00" in path_part or path_part.strip().startswith(("/", "\\")) or ":" in path_part:
            continue
        if not (canon_uri := file_rel_to_uri.get(_collapse_safe_rel_segments(path_part.strip()))):
            continue
        conn.execute(
            "INSERT OR IGNORE INTO architectural_notes (project_id, target_uri, summary_ru, risk_level, updated_at_iso, target_signature_hash, "
            "target_body_hash, saved_revision, provenance, ttl_days) SELECT project_id, ?, summary_ru, risk_level, updated_at_iso, "
            "target_signature_hash, target_body_hash, saved_revision, provenance, ttl_days FROM architectural_notes WHERE project_id = ? AND target_uri = ?",
            (canon_uri, project_id, raw_uri),
        )
        conn.execute("DELETE FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (project_id, raw_uri))
        migrated += 1
    return migrated


def evaluate_note_staleness(note_row: Any, node_row: Any, now_utc: datetime | None = None) -> tuple[bool, str]:
    """Проверяет устаревание заметки: `target_deleted`, `signature_changed`, `content_changed` или `ttl_expired`."""
    if node_row is None:
        return True, "target_deleted"
    note_sig, node_sig = str(_get_field(note_row, "target_signature_hash", "") or "").strip(), str(_get_field(node_row, "signature_hash", "") or "").strip()
    if note_sig and node_sig and note_sig != node_sig:
        return True, "signature_changed"
    note_body, node_body = str(_get_field(note_row, "target_body_hash", "") or "").strip(), str(_get_field(node_row, "body_hash", "") or "").strip()
    if not note_sig and note_body and node_body and note_body != node_body:
        return True, "content_changed"
    ttl_days = int(_get_field(note_row, "ttl_days", 0) or 0)
    if ttl_days > 0 and (updated_iso := str(_get_field(note_row, "updated_at_iso", "") or "").strip()):
        try:
            updated_dt = datetime.fromisoformat(updated_iso)
        except ValueError:
            return False, ""
        as_utc = lambda dt: dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt
        if as_utc(now_utc or datetime.now(timezone.utc)) >= as_utc(updated_dt) + timedelta(days=ttl_days):
            return True, "ttl_expired"
    return False, ""


def save_architectural_note_record(
    db_path: Path, project_id: str, target_uri: str, summary_ru: str,
    risk_level: str = "", provenance: str = "human", ttl_days: int = 0, legacy_raw_uri: str = "",
) -> None:
    """Валидирует, санитизирует и атомарно сохраняет заметку со штампами сигнатуры и ревизии."""
    raw_stripped, legacy_stripped = str(target_uri or "").strip(), str(legacy_raw_uri or "").strip()
    norm_uri = normalize_note_target_uri(raw_stripped)
    clean_risk, clean_prov = str(risk_level or "").strip().lower(), str(provenance or "").strip().lower()
    if not norm_uri:
        raise ValueError("Параметр target_uri не может быть пустым.")
    if clean_risk not in ALLOWED_NOTE_RISK_LEVELS:
        raise ValueError("Параметр risk_level должен быть одним из: '', 'low', 'medium', 'critical'.")
    if clean_prov not in ALLOWED_NOTE_PROVENANCE:
        raise ValueError("Параметр provenance должен быть одним из: 'human', 'agent', 'auto'.")
    if isinstance(ttl_days, bool) or not isinstance(ttl_days, int) or ttl_days < 0 or ttl_days > MAX_NOTE_TTL_DAYS:
        raise ValueError(f"Параметр ttl_days должен быть целым числом в диапазоне 0..{MAX_NOTE_TTL_DAYS}.")
    clean_summary, now_iso = sanitize_note_summary(summary_ru, max_len=MAX_NOTE_SUMMARY_CHARS), utc_now_iso()
    with closing(open_sqlite_connection(db_path)) as conn:
        with begin_immediate_transaction(conn):
            existing = conn.execute("SELECT risk_level FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (project_id, norm_uri)).fetchone()
            legacy_risk = ""
            if not clean_risk and existing is None and legacy_stripped and legacy_stripped != norm_uri:
                lrow = conn.execute("SELECT risk_level FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (project_id, legacy_stripped)).fetchone()
                legacy_risk = str(lrow["risk_level"] or "") if lrow else ""
            effective_risk = clean_risk or (str(existing["risk_level"]) if existing else legacy_risk)
            nrow = conn.execute("SELECT signature_hash, body_hash FROM nodes WHERE project_id = ? AND uri = ?", (project_id, norm_uri)).fetchone()
            sig_hash, body_hash = (str(nrow["signature_hash"]), str(nrow["body_hash"])) if nrow else ("", "")
            prow = conn.execute("SELECT index_revision FROM projects WHERE project_id = ?", (project_id,)).fetchone()
            saved_rev = int(prow["index_revision"]) if prow else 0
            if not clean_summary and not effective_risk:
                conn.execute("DELETE FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (project_id, norm_uri))
            else:
                conn.execute(
                    "INSERT OR REPLACE INTO architectural_notes (project_id, target_uri, summary_ru, risk_level, updated_at_iso, "
                    "target_signature_hash, target_body_hash, saved_revision, provenance, ttl_days) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (project_id, norm_uri, clean_summary, effective_risk, now_iso, sig_hash, body_hash, saved_rev, clean_prov, ttl_days),
                )
            for old_uri in {u for u in (raw_stripped, legacy_stripped) if u and u != norm_uri}:
                conn.execute("DELETE FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (project_id, old_uri))
            conn.execute("UPDATE nodes SET summary_ru = ? WHERE project_id = ? AND uri = ?", (clean_summary, project_id, norm_uri))
            conn.execute("UPDATE nodes_fts SET summary_ru = ? WHERE project_id = ? AND uri = ?", (clean_summary, project_id, norm_uri))
            if effective_risk:
                conn.execute("UPDATE nodes SET risk_level = ? WHERE project_id = ? AND uri = ?", (effective_risk, project_id, norm_uri))


def list_architectural_notes_enriched(db_path: Path, project_id: str) -> list[dict[str, Any]]:
    """Возвращает непустые заметки по приоритету `critical -> medium -> low` с флагами устаревания."""
    now_utc = datetime.now(timezone.utc)
    with closing(open_sqlite_connection(db_path)) as conn:
        rows = conn.execute(
            "SELECT a.target_uri, a.summary_ru, a.risk_level AS note_risk_level, a.updated_at_iso, a.target_signature_hash, "
            "a.target_body_hash, a.saved_revision, a.provenance, a.ttl_days, n.uri AS matched_node_uri, n.name AS node_name, "
            "n.rel_path AS node_rel_path, n.node_type AS node_type_val, COALESCE(n.c4_level, 4) AS c4_level, "
            "n.signature_hash AS node_signature_hash, n.body_hash AS node_body_hash FROM architectural_notes a "
            "LEFT JOIN nodes n ON n.project_id = a.project_id AND n.uri = (CASE WHEN LOWER(a.target_uri) LIKE 'domain://%' "
            "AND LENGTH(LTRIM(SUBSTR(a.target_uri, 10), '/')) > 0 THEN 'c3://domain/' || LTRIM(SUBSTR(a.target_uri, 10), '/') "
            "ELSE a.target_uri END) WHERE a.project_id = ? AND a.summary_ru != '' "
            "ORDER BY CASE COALESCE(NULLIF(a.risk_level, ''), n.risk_level, '') WHEN 'critical' THEN 0 WHEN 'medium' THEN 1 "
            "WHEN 'low' THEN 2 ELSE 3 END, c4_level ASC, a.updated_at_iso DESC", (project_id,),
        ).fetchall()
    result: list[dict[str, Any]] = []
    for r in rows:
        norm_uri = normalize_note_target_uri(str(r["target_uri"]))
        node_ctx = {"signature_hash": str(r["node_signature_hash"] or ""), "body_hash": str(r["node_body_hash"] or "")} if r["matched_node_uri"] is not None else None
        is_stale, stale_reason = evaluate_note_staleness(r, node_ctx, now_utc=now_utc)
        result.append({
            "target_uri": norm_uri, "summary_ru": str(r["summary_ru"]), "note_risk_level": str(r["note_risk_level"]),
            "updated_at_iso": str(r["updated_at_iso"]), "name": str(r["node_name"]) if r["node_name"] is not None else norm_uri,
            "rel_path": str(r["node_rel_path"] or ""), "node_type": str(r["node_type_val"] or "Note"),
            "c4_level": int(r["c4_level"]), "provenance": str(r["provenance"] or "human"),
            "saved_revision": int(r["saved_revision"] or 0), "ttl_days": int(r["ttl_days"] or 0),
            "is_stale": is_stale, "stale_reason": stale_reason,
        })
    return result
