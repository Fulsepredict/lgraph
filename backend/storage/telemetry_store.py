"""
Неблокирующая телеметрия капсулы (`*_telemetry.sqlite3`) и безопасный ключ задачи по Git HEAD.
DAG: `core.config / schema -> telemetry_store -> note_telemetry_store`.
"""

from __future__ import annotations

import json
import os
import re
import threading
from collections import OrderedDict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.core.config import is_reparse_or_symlink
from backend.storage.schema import begin_immediate_transaction, open_sqlite_connection, utc_now_iso

MAX_TELEMETRY_BUFFER_ENTRIES: int = 256
_GIT_SMALL_FILE_MAX_BYTES: int = 256
_PACKED_REFS_MAX_BYTES: int = 1024 * 1024
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_TELEMETRY_SCHEMA_DDL: str = (
    "CREATE TABLE IF NOT EXISTS capsule_telemetry (project_id TEXT NOT NULL, task_key TEXT NOT NULL, "
    "index_revision INTEGER NOT NULL DEFAULT 0, packed_uris_json TEXT NOT NULL DEFAULT '[]', "
    "omitted_uris_json TEXT NOT NULL DEFAULT '[]', read_uris_json TEXT NOT NULL DEFAULT '[]', "
    "edited_uris_json TEXT NOT NULL DEFAULT '[]', edit_recall REAL NOT NULL DEFAULT 0.0, "
    "edited_but_omitted_json TEXT NOT NULL DEFAULT '[]', updated_at_iso TEXT NOT NULL DEFAULT '', "
    "PRIMARY KEY (project_id, task_key));"
)
_TELEMETRY_LOCK = threading.Lock()
_TELEMETRY_BUFFER: OrderedDict[tuple[str, str, str], dict[str, Any]] = OrderedDict()


def get_telemetry_db_path(db_path: Path) -> Path:
    """Возвращает путь к отдельной SQLite БД телеметрии (`*_telemetry.sqlite3`)."""
    return db_path.with_name(f"{db_path.stem}_telemetry.sqlite3")


def _is_unsafe_raw_git_path(raw_text: str) -> bool:
    slashed = raw_text.replace("/", "\\") if raw_text else ""
    return not raw_text or "\x00" in raw_text or slashed.startswith(("\\\\", "\\??\\"))


def _read_first_line_bounded(path: Path) -> str:
    try:
        with open(path, "rb") as fh:
            data = fh.read(_GIT_SMALL_FILE_MAX_BYTES + 1)
        lines = data.decode("utf-8").splitlines() if (data and len(data) <= _GIT_SMALL_FILE_MAX_BYTES) else []
        return lines[0].strip() if lines else ""
    except (OSError, UnicodeDecodeError):
        return ""


def _resolve_checked_git_dir(base_dir: Path, raw_target: str) -> Path | None:
    cleaned = raw_target.strip()
    if _is_unsafe_raw_git_path(cleaned):
        return None
    # Проверяем всю цепочку каталогов сверху вниз на симлинки/NTFS Junctions строго ДО `is_dir()` и `.resolve()`
    unres = Path(os.path.abspath(os.path.join(str(base_dir), cleaned)))
    for seg in reversed((unres, *unres.parents)):
        if seg == seg.parent:
            continue
        if not os.path.lexists(seg) or is_reparse_or_symlink(seg):
            return None
    if not unres.is_dir():
        return None
    return unres.resolve(strict=False)


def _safe_child_file(base_dir: Path, parts: tuple[str, ...]) -> tuple[Path | None, bool]:
    base_resolved, cur = base_dir.resolve(strict=False), Path(os.path.abspath(str(base_dir)))
    for part in parts:
        cur = Path(os.path.abspath(os.path.join(str(cur), part)))
        if not os.path.lexists(cur):
            return None, False
        if is_reparse_or_symlink(cur):
            return None, True
    if not cur.is_file():
        return None, False
    return (cur, False) if cur.resolve(strict=False).is_relative_to(base_resolved) else (None, True)


def _locate_git_dirs(project_root: Path) -> tuple[Path, Path] | None:
    if _is_unsafe_raw_git_path(root_str := str(project_root)):
        return None
    dot_git = Path(os.path.abspath(os.path.join(root_str, ".git")))
    if not os.path.lexists(dot_git) or is_reparse_or_symlink(dot_git):
        return None
    if dot_git.is_dir():
        resolved = dot_git.resolve(strict=False)
        return resolved, resolved
    first_line = _read_first_line_bounded(dot_git) if dot_git.is_file() else ""
    git_dir = _resolve_checked_git_dir(project_root, first_line[7:]) if first_line.lower().startswith("gitdir:") else None
    if git_dir is None:
        return None
    if not os.path.lexists(Path(os.path.abspath(os.path.join(str(git_dir), "commondir")))):
        return git_dir, git_dir
    cfile, violated = _safe_child_file(git_dir, ("commondir",))
    common_dir = _resolve_checked_git_dir(git_dir, raw_c) if (not violated and cfile and (raw_c := _read_first_line_bounded(cfile))) else None
    return (git_dir, common_dir) if common_dir is not None else None


def locate_safe_git_dirs(project_root: Path) -> tuple[Path, Path] | None:
    """Публичный валидатор `.git` (блокирует симлинки, NTFS Junctions и UNC/SMB в `gitdir:`/`commondir`)."""
    return _locate_git_dirs(project_root)


def _read_packed_ref_sha(common_dir: Path, ref_name: str) -> str | None:
    pfile, violated = _safe_child_file(common_dir, ("packed-refs",))
    if violated or pfile is None:
        return None
    target_bytes, remaining = ref_name.encode("utf-8"), _PACKED_REFS_MAX_BYTES
    with open(pfile, "rb") as fh:
        while remaining > 0 and (chunk := fh.readline(remaining)):
            remaining -= len(chunk)
            if remaining <= 0 and not chunk.endswith(b"\n"):
                break
            stripped = chunk.strip()
            if not stripped or stripped.startswith((b"#", b"^")):
                continue
            parts = stripped.split(None, 1)
            if (
                len(parts) == 2
                and parts[1] == target_bytes
                and parts[0].isascii()
                and _GIT_SHA_RE.fullmatch(sha_text := parts[0].decode("ascii"))
            ):
                return sha_text[:7].lower()
    return None


def compute_daily_git_task_key(project_root: Path | None) -> str:
    """Возвращает `YYYY-MM-DD:<sha7>` (или `YYYY-MM-DD:nogit`, а при `None` — `"default"`)."""
    if project_root is None:
        return "default"
    utc_today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    fallback = f"{utc_today}:nogit"
    try:
        dirs = _locate_git_dirs(project_root)
        if dirs is None:
            return fallback
        git_dir, common_dir = dirs
        hfile, violated = _safe_child_file(git_dir, ("HEAD",))
        head_line = _read_first_line_bounded(hfile) if (not violated and hfile is not None) else ""
        if _GIT_SHA_RE.fullmatch(head_line):
            return f"{utc_today}:{head_line[:7].lower()}"
        if not head_line.startswith("ref:"):
            return fallback
        ref_name = head_line[4:].strip()
        ref_parts = tuple(ref_name.split("/"))
        if not ref_name.startswith("refs/") or any(b in ref_name for b in ("\x00", "\\", "..", ":")) or len(ref_parts) < 2 or any(p in ("", ".", "..") for p in ref_parts):
            return fallback
        for base in (git_dir,) if common_dir == git_dir else (git_dir, common_dir):
            rfile, r_violated = _safe_child_file(base, ref_parts)
            if r_violated:
                return fallback
            if rfile is not None:
                cand = _read_first_line_bounded(rfile)
                return f"{utc_today}:{cand[:7].lower()}" if _GIT_SHA_RE.fullmatch(cand) else fallback
        packed_sha7 = _read_packed_ref_sha(common_dir, ref_name)
        return f"{utc_today}:{packed_sha7}" if packed_sha7 else fallback
    except OSError:
        return fallback


def _buffer_key(db_path: Path, project_id: str, task_key: str) -> tuple[str, str, str]:
    # Используем normcase(abspath) вместо resolve() для 0 файловых системных вызовов (< 0.05 мс)
    return (os.path.normcase(os.path.abspath(str(db_path))), project_id, str(task_key or "").strip() or "default")


def _get_or_create_entry_locked(key: tuple[str, str, str]) -> dict[str, Any]:
    entry = _TELEMETRY_BUFFER.get(key)
    if entry is None:
        entry = {"index_revision": 0, "packed_uris": set(), "omitted_uris": set(), "read_uris": set(), "edited_uris": set(), "updated_at_iso": ""}
        _TELEMETRY_BUFFER[key] = entry
        while len(_TELEMETRY_BUFFER) > MAX_TELEMETRY_BUFFER_ENTRIES:
            _TELEMETRY_BUFFER.popitem(last=False)
    else:
        _TELEMETRY_BUFFER.move_to_end(key)
    return entry


def _clean_uri_set(uris: list[str]) -> set[str]:
    return {str(u).strip() for u in (uris or []) if str(u).strip()}


def _uri_to_rel_path(uri_or_path: str) -> str:
    text = uri_or_path.strip().replace("\\", "/")
    return (text.split("://", 1)[1] if "://" in text else text).split("#", 1)[0].strip("/")


def _score_capsule(packed_set: set[str], omitted_set: set[str], edited_set: set[str]) -> tuple[float, list[str]]:
    packed_rels = {_uri_to_rel_path(u) for u in packed_set if _uri_to_rel_path(u)}
    omitted_rels = {_uri_to_rel_path(u) for u in omitted_set if _uri_to_rel_path(u)}
    hits, edited_but_omitted = 0, []
    for ed in sorted(edited_set):
        rp = "" if "#" in ed else _uri_to_rel_path(ed)
        if ed in packed_set or (rp and rp in packed_rels):
            hits += 1
        elif ed in omitted_set or (rp and rp in omitted_rels):
            edited_but_omitted.append(ed)
    return (round(hits / len(edited_set), 4) if edited_set else 0.0), edited_but_omitted


def record_capsule_pack(
    db_path: Path, project_id: str, index_revision: int, packed_uris: list[str], omitted_uris: list[str], task_key: str = ""
) -> None:
    """Буферизует выданные и опущенные URI капсулы строго в памяти (0 блокировок SQLite, `< 0.05 мс`)."""
    key, now_iso = _buffer_key(db_path, project_id, task_key), utc_now_iso()
    clean_packed, clean_omitted = _clean_uri_set(packed_uris), _clean_uri_set(omitted_uris)
    with _TELEMETRY_LOCK:
        entry = _get_or_create_entry_locked(key)
        entry["index_revision"] = int(index_revision)
        entry["packed_uris"].update(clean_packed)
        entry["omitted_uris"].update(clean_omitted)
        entry["omitted_uris"].difference_update(entry["packed_uris"])
        entry["updated_at_iso"] = now_iso


def record_capsule_read(db_path: Path, project_id: str, read_uris: list[str], task_key: str = "") -> None:
    """Буферизует прочитанные агентом URI строго в памяти (0 блокировок SQLite, `< 0.05 мс`)."""
    key, clean_read, now_iso = _buffer_key(db_path, project_id, task_key), _clean_uri_set(read_uris), utc_now_iso()
    with _TELEMETRY_LOCK:
        entry = _get_or_create_entry_locked(key)
        entry["read_uris"].update(clean_read)
        entry["updated_at_iso"] = now_iso


def record_capsule_edits_and_score(db_path: Path, project_id: str, edited_uris: list[str], task_key: str = "") -> dict[str, Any]:
    """Считает `edit_recall` и best-effort атомарно объединяет/сохраняет запись в `*_telemetry.sqlite3`."""
    key, clean_edited, now_iso = _buffer_key(db_path, project_id, task_key), _clean_uri_set(edited_uris), utc_now_iso()
    effective_key = key[2]
    with _TELEMETRY_LOCK:
        entry = _get_or_create_entry_locked(key)
        entry["edited_uris"].update(clean_edited)
        entry["updated_at_iso"] = now_iso
        index_rev, packed_set, omitted_set = int(entry["index_revision"]), set(entry["packed_uris"]), set(entry["omitted_uris"])
        read_set, edited_set = set(entry["read_uris"]), set(entry["edited_uris"])
    edit_recall, edited_but_omitted = _score_capsule(packed_set, omitted_set, edited_set)
    try:
        with closing(open_sqlite_connection(get_telemetry_db_path(db_path))) as conn:
            conn.executescript(_TELEMETRY_SCHEMA_DDL)
            with begin_immediate_transaction(conn):
                row = conn.execute(
                    "SELECT index_revision, packed_uris_json, omitted_uris_json, read_uris_json, edited_uris_json "
                    "FROM capsule_telemetry WHERE project_id = ? AND task_key = ?", (project_id, effective_key),
                ).fetchone()
                if row:
                    index_rev = max(index_rev, int(row["index_revision"] or 0))
                    for target_set, col in ((packed_set, "packed_uris_json"), (omitted_set, "omitted_uris_json"), (read_set, "read_uris_json"), (edited_set, "edited_uris_json")):
                        target_set.update(_clean_uri_set(json.loads(row[col] or "[]")))
                    omitted_set.difference_update(packed_set)
                edit_recall, edited_but_omitted = _score_capsule(packed_set, omitted_set, edited_set)
                conn.execute(
                    "INSERT OR REPLACE INTO capsule_telemetry (project_id, task_key, index_revision, packed_uris_json, omitted_uris_json, "
                    "read_uris_json, edited_uris_json, edit_recall, edited_but_omitted_json, updated_at_iso) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (project_id, effective_key, index_rev, json.dumps(sorted(packed_set), ensure_ascii=False),
                     json.dumps(sorted(omitted_set), ensure_ascii=False), json.dumps(sorted(read_set), ensure_ascii=False),
                     json.dumps(sorted(edited_set), ensure_ascii=False), edit_recall, json.dumps(edited_but_omitted, ensure_ascii=False), now_iso),
                )
    except Exception:
        pass
    with _TELEMETRY_LOCK:
        entry = _get_or_create_entry_locked(key)
        entry["index_revision"] = max(int(entry["index_revision"]), index_rev)
        for k_name, src in (("packed_uris", packed_set), ("omitted_uris", omitted_set), ("read_uris", read_set), ("edited_uris", edited_set)):
            entry[k_name].update(src)
        entry["omitted_uris"].difference_update(entry["packed_uris"])
        entry["updated_at_iso"] = max(str(entry["updated_at_iso"]), now_iso)
    return {"task_key": effective_key, "packed_count": len(packed_set), "read_count": len(read_set), "edited_count": len(edited_set), "edit_recall": edit_recall, "edited_but_omitted_uris": edited_but_omitted}
