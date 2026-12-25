"""Файловый периметр `<run_dir>`, проверка путей репозитория и нормализация цитат `fortress_audit`."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from backend.core.config import (
    BINARY_OR_SKIPPED_EXTENSIONS,
    MAX_SOURCE_FILE_BYTES,
    _assert_no_reparse_in_chain,
    _enforce_root_denylist,
    _normalize_win32_extended_local_path,
    is_reparse_or_symlink,
    restrict_path_acl,
    should_ignore_dir,
    validate_safe_project_root,
)
from backend.core.models import compute_sha256_bytes

from . import ALLOWED_IN_REPO_RUN_DIRS, IGNORED_SCAN_DIRS, SEVERITY_RANK
from .secret_redactor import PEM_BLOCK_RE as PEM_BLOCK_RE, REDACTED_MARKER as REDACTED_MARKER, redact_fortress_secrets as redact_fortress_secrets

MAX_JSON_ARTIFACT_BYTES: int = 16 * 1024 * 1024
_TEST_PATH_PARTS: frozenset[str] = frozenset({"test", "tests", "__tests__", "fixtures", "testdata", "mocks", "conftest.py"})
_TEMPLATE_SUFFIXES: tuple[str, ...] = (".example", ".sample", ".template", ".dist", ".schema", ".defaults")
_AUDIT_TEXT_OVERRIDES: frozenset[str] = frozenset({".lock", ".svg"})
_DOC_ONLY_EVIDENCE_SUFFIXES: frozenset[str] = frozenset({".md", ".markdown", ".rst"})


def _validate_raw_non_empty_local_str(raw_value: str | Path | None, label: str) -> str:
    if raw_value is None:
        raise ValueError(f"Путь {label} не может быть пустым.")
    raw_str = str(raw_value).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError(f"Путь {label} не может быть пустым или содержать нулевые байты.")
    return _normalize_win32_extended_local_path(raw_str)


def _check_run_dir_vs_project_root(run_dir: Path, project_root: Path) -> None:
    if run_dir == project_root:
        raise ValueError(f"Отклонено по безопасности: run_dir не может совпадать с project_root ({run_dir}).")
    if project_root.is_relative_to(run_dir):
        raise ValueError(f"Отклонено по безопасности: run_dir не может быть родителем project_root ({run_dir}).")
    if run_dir.is_relative_to(project_root):
        rel = run_dir.relative_to(project_root)
        if not rel.parts or rel.parts[0].lower() not in ALLOWED_IN_REPO_RUN_DIRS:
            raise ValueError(f"Вложенный в project_root run_dir разрешён только внутри {sorted(ALLOWED_IN_REPO_RUN_DIRS)} ({run_dir}).")


def init_safe_run_dir(raw_run_dir: str | Path, project_root: Path) -> Path:
    """Инициализирует `<run_dir>` на Волне 0: проверки UNC/симлинков/denylist ДО `mkdir`, однократный `restrict_path_acl`."""
    norm_run_str = _validate_raw_non_empty_local_str(raw_run_dir, "run_dir")
    safe_root = validate_safe_project_root(project_root)
    abs_run = Path(os.path.abspath(norm_run_str))
    if os.path.lexists(abs_run) and (is_reparse_or_symlink(abs_run) or not abs_run.is_dir()):
        raise ValueError(f"Отклонено по безопасности: run_dir является симлинком/Junction или файлом ({abs_run}).")
    _assert_no_reparse_in_chain(abs_run, existing_only=True, label="run_dir")
    pre_resolved = Path(_normalize_win32_extended_local_path(str(abs_run.resolve(strict=False))))
    _enforce_root_denylist(pre_resolved)
    _check_run_dir_vs_project_root(pre_resolved, safe_root)

    pre_resolved.mkdir(parents=True, exist_ok=True)
    validated_run = validate_safe_project_root(pre_resolved, allowed_roots=[])
    _check_run_dir_vs_project_root(validated_run, safe_root)
    restrict_path_acl(validated_run, is_dir=True)
    return validated_run


def read_safe_raw_bytes(file_path: Path, max_bytes: int = MAX_JSON_ARTIFACT_BYTES) -> bytes:
    if not os.path.lexists(file_path) or is_reparse_or_symlink(file_path) or not file_path.is_file():
        raise ValueError(f"Файл отсутствует, не является обычным файлом или содержит симлинк: {file_path}")
    if (size := file_path.stat().st_size) > max_bytes:
        raise ValueError(f"Превышен лимит размера файла ({size} > {max_bytes} байт): {file_path}")
    return file_path.read_bytes()


def read_safe_json_artifact(file_path: Path, max_bytes: int = MAX_JSON_ARTIFACT_BYTES) -> dict[str, Any]:
    raw = read_safe_raw_bytes(file_path, max_bytes=max_bytes)
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Некорректный UTF-8 JSON в файле {file_path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Корневой элемент JSON обязан быть объектом (dict): {file_path}")
    return parsed


def open_existing_run_dir(raw_run_dir: str | Path, project_root: Path | None = None) -> tuple[Path, Path]:
    """`100% read-only` открытие `<run_dir>` (`0` `mkdir`, `0` `icacls`) со сверкой `PROJECT_ROOT_MISMATCH`."""
    norm_run_str = _validate_raw_non_empty_local_str(raw_run_dir, "run_dir")
    arg_root = validate_safe_project_root(project_root) if project_root is not None else None
    abs_run = Path(os.path.abspath(norm_run_str))
    if not os.path.lexists(abs_run) or is_reparse_or_symlink(abs_run) or not abs_run.is_dir():
        raise ValueError(f"Существующий безопасный каталог run_dir не найден: {abs_run}")
    _assert_no_reparse_in_chain(abs_run, existing_only=False, label="run_dir")
    resolved_run = Path(_normalize_win32_extended_local_path(str(abs_run.resolve(strict=True))))
    _enforce_root_denylist(resolved_run)

    inv_data = read_safe_json_artifact(resolved_run / "inventory.json")
    raw_inv_root = inv_data.get("project_root")
    if not isinstance(raw_inv_root, str) or not raw_inv_root.strip():
        raise ValueError("В inventory.json отсутствует строковое поле project_root.")
    inv_root = validate_safe_project_root(raw_inv_root)
    if arg_root is not None and inv_root != arg_root:
        raise ValueError(f"PROJECT_ROOT_MISMATCH: project_root из inventory.json ({inv_root}) != переданный ({arg_root}).")
    _check_run_dir_vs_project_root(resolved_run, inv_root)
    return resolved_run, inv_root


def _sanitize_strict_rel_parts(raw_rel_path: str) -> tuple[str, ...]:
    if not isinstance(raw_rel_path, str):
        raise ValueError("Относительный путь файла должен быть строкой.")
    cleaned = raw_rel_path.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned or cleaned.startswith("/"):
        raise ValueError(f"Недопустимый относительный путь: {raw_rel_path!r}")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    parts = tuple(seg for seg in cleaned.split("/") if seg)
    if not parts or ":" in parts[0] or any(seg in (".", "..") for seg in parts):
        raise ValueError(f"Выход за пределы корня или спецсегмент в пути: {raw_rel_path!r}")
    return parts


def is_excluded_audit_path(rel_path: str) -> bool:
    """Отклоняет служебные каталоги (`IGNORED_SCAN_DIRS`, `ALLOWED_IN_REPO_RUN_DIRS`, релизные сборки)."""
    try:
        parts = _sanitize_strict_rel_parts(rel_path)
    except ValueError:
        return True
    return any(s.lower() in IGNORED_SCAN_DIRS or s.lower() in ALLOWED_IN_REPO_RUN_DIRS for s in parts) or any(should_ignore_dir(d) for d in parts[:-1])


def is_test_or_fixture_path(rel_path: str) -> bool:
    parts_low = [p.lower() for p in rel_path.replace("\\", "/").split("/") if p]
    if any(p in _TEST_PATH_PARTS for p in parts_low):
        return True
    fn = parts_low[-1] if parts_low else ""
    return fn.startswith("test_") or fn.endswith(("_test.py", ".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.js", *_TEMPLATE_SUFFIXES))


def resolve_safe_repo_file(project_root: Path, rel_path: str, must_exist: bool = True) -> Path:
    """Проверяет файл внутри `project_root` (без симлинков и вне `IGNORED_SCAN_DIRS` / `ALLOWED_IN_REPO_RUN_DIRS`)."""
    parts = _sanitize_strict_rel_parts(rel_path)
    norm_rel = "/".join(parts)
    if is_excluded_audit_path(norm_rel):
        raise ValueError(f"Путь относится к исключённым служебным директориям или артефактам аудита: {norm_rel}")
    cur = Path(os.path.abspath(str(project_root)))
    for seg in parts:
        cur = Path(os.path.abspath(os.path.join(str(cur), seg)))
        if os.path.lexists(cur) and is_reparse_or_symlink(cur):
            raise ValueError(f"Отклонено по безопасности: симлинк/Junction в пути репозитория ({norm_rel}).")
    resolved = cur.resolve(strict=False)
    if resolved == project_root or not resolved.is_relative_to(project_root):
        raise ValueError(f"Путь выходит за пределы project_root: {norm_rel}")
    if must_exist and (not os.path.lexists(cur) or not cur.is_file()):
        raise ValueError(f"Файл репозитория не найден или не является обычным файлом: {norm_rel}")
    return cur


def iter_safe_repo_files(project_root: Path, excluded_run_dir: Path | None = None) -> list[tuple[str, Path]]:
    """Детерминированный обход обычных файлов проекта без симлинков, `IGNORED_SCAN_DIRS` и `excluded_run_dir`."""
    results: list[tuple[str, Path]] = []
    excl_res = excluded_run_dir.resolve(strict=False) if excluded_run_dir is not None else None
    for dirpath, dirnames, filenames in os.walk(project_root, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames)
            if d.lower() not in IGNORED_SCAN_DIRS and d.lower() not in ALLOWED_IN_REPO_RUN_DIRS
            and not should_ignore_dir(d) and not is_reparse_or_symlink(cur_dir / d)
            and (excl_res is None or (cur_dir / d).resolve(strict=False) != excl_res)
        ]
        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if fname.lower() in ALLOWED_IN_REPO_RUN_DIRS or is_reparse_or_symlink(fpath) or not fpath.is_file():
                continue
            rel_posix = fpath.relative_to(project_root).as_posix()
            if not is_excluded_audit_path(rel_posix):
                results.append((rel_posix, fpath))
    results.sort(key=lambda item: item[0])
    return results


def compute_repo_manifest_sha256(project_root: Path, excluded_run_dir: Path | None = None) -> dict[str, str]:
    manifest: dict[str, str] = {}
    for rel_posix, fpath in iter_safe_repo_files(project_root, excluded_run_dir=excluded_run_dir):
        try:
            sz = fpath.stat().st_size
            manifest[rel_posix] = compute_sha256_bytes(fpath.read_bytes()) if sz <= MAX_SOURCE_FILE_BYTES * 8 else f"size:{sz}"
        except OSError:
            continue
    return manifest


def normalize_code_quote(text: str) -> str:
    return "\n".join(line.strip() for line in text.splitlines() if line.strip())


def has_substantial_quote_content(
    norm_redacted_quote: str, full_file_non_secret_non_ws_len: int = 100, full_file_total_non_ws_len: int | None = None
) -> bool:
    """Требует `>= 12` non-ws символов всего и `>= 6` non-ws вне `<REDACTED_SECRET>` (с учётом малых файлов)."""
    total_non_ws = sum(1 for ch in norm_redacted_quote if not ch.isspace())
    if total_non_ws <= 0:
        return False
    context_non_ws = sum(1 for ch in norm_redacted_quote.replace(REDACTED_MARKER, "") if not ch.isspace())
    req_context = min(6, max(0, full_file_non_secret_non_ws_len))
    req_total = min(12, max(1, full_file_total_non_ws_len)) if full_file_total_non_ws_len is not None else (
        min(12, max(1, full_file_non_secret_non_ws_len)) if full_file_non_secret_non_ws_len < 6 else 12
    )
    return total_non_ws >= req_total and context_non_ws >= req_context


def max_severity(sev_a: str, sev_b: str) -> str:
    return sev_a if SEVERITY_RANK.get(sev_a, -1) >= SEVERITY_RANK.get(sev_b, -1) else sev_b


def normalize_http_endpoint_key(method: str, raw_path: str) -> str:
    parts = [seg for seg in raw_path.strip().split("/") if seg]
    return f"{method.strip().upper()} {'/' + '/'.join(parts) if parts else '/'}"


def is_likely_binary_file(path: Path, head_bytes: bytes) -> bool:
    sfx = path.suffix.lower()
    return (sfx not in _AUDIT_TEXT_OVERRIDES and sfx in BINARY_OR_SKIPPED_EXTENSIONS) or b"\x00" in head_bytes[:8192]


def is_doc_only_evidence_list(ev_list: list[Any]) -> bool:
    """Возвращает `True`, если список непуст и ВСЕ доказательства ссылаются только на `.md`/`.markdown`/`.rst`."""
    file_evs = [ev for ev in ev_list if isinstance(ev, dict) and isinstance(ev.get("file"), str) and ev["file"].strip()]
    if not file_evs or len(file_evs) != len(ev_list):
        return False
    return all(Path(ev["file"].strip()).suffix.lower() in _DOC_ONLY_EVIDENCE_SUFFIXES for ev in file_evs)
