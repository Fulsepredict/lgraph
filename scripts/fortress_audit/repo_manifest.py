r"""
Git-учитывающий обход файлов и криптографический манифест `<run_dir>/repo_manifest.json` (`prod-fortress-auditor v2.1.0`).

Защита от UNC/SMB утечек NTLMv2 по спецификации `git-config(1)` и `git(1)`:
До вызова `git.exe` проверяются `index`, `config` и `config.worktree` в `git_dir` и `common_dir` через
посимвольный автомат `git_config_guard.py`, а в `git` явно передаются `--git-dir` и `--work-tree` до `ls-files`.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from backend.core.config import MAX_SOURCE_FILE_BYTES, is_reparse_or_symlink
from backend.core.models import compute_sha256_bytes
from backend.storage.telemetry_store import locate_safe_git_dirs

from . import ALLOWED_IN_REPO_RUN_DIRS, SCHEMA_VERSION, atomic_write_json_stdlib
from .git_config_guard import is_safe_local_git_config as _is_safe_local_git_config
from .models_and_paths import (
    is_excluded_audit_path,
    iter_safe_repo_files,
    read_safe_json_artifact,
    resolve_safe_repo_file,
)

REPO_MANIFEST_FILENAME: str = "repo_manifest.json"


def _run_safe_git_ls_files(project_root: Path, extra_args: tuple[str, ...]) -> list[str] | None:
    """Вызывает read-only `git ls-files` с фиксированными `--git-dir`/`--work-tree` после проверки конфигов."""
    git_dirs = locate_safe_git_dirs(project_root)
    if git_dirs is None:
        return None
    git_dir, common_dir = git_dirs
    idx_path = git_dir / "index"
    if os.path.lexists(idx_path) and (is_reparse_or_symlink(idx_path) or not idx_path.is_file()):
        return None
    cfg_candidates = {
        git_dir / "config",
        git_dir / "config.worktree",
        common_dir / "config",
        common_dir / "config.worktree",
    }
    if not all(_is_safe_local_git_config(cp) for cp in cfg_candidates):
        return None

    safe_dir_posix = project_root.resolve().as_posix()
    git_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_CEILING_DIRECTORIES"] = str(project_root.parent)
    git_env["GIT_CONFIG_NOSYSTEM"] = "1"
    git_env["GIT_CONFIG_SYSTEM"] = os.devnull
    git_env["GIT_CONFIG_GLOBAL"] = os.devnull
    git_env["GIT_ATTR_NOSYSTEM"] = "1"
    git_env["LC_ALL"] = "C"
    cmd = [
        "git", "--no-pager", "--no-optional-locks",
        f"--git-dir={git_dir}",
        f"--work-tree={project_root}",
        "-C", str(project_root),
        "-c", f"safe.directory={safe_dir_posix}",
        "-c", "core.quotepath=false",
        "-c", "core.fsmonitor=false",
        "-c", "core.excludesFile=",
        "-c", "core.attributesFile=",
        "-c", "core.hooksPath=",
        "ls-files", "-z", *extra_args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=8,
            check=False,
            env=git_env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    entries: list[str] = []
    for raw_entry in proc.stdout.split(b"\x00"):
        if raw_entry:
            rel_str = raw_entry.decode("utf-8", errors="replace").strip().replace("\\", "/")
            if rel_str:
                entries.append(rel_str)
    return entries


def list_safe_git_repo_state(
    project_root: Path,
    excluded_run_dir: Path | None = None,
) -> tuple[bool, set[str], list[tuple[str, Path]]]:
    """Возвращает `(git_available, tracked_rel_set, audited_unignored_files)` строго по версионируемым `.gitignore`."""
    raw_tracked = _run_safe_git_ls_files(project_root, ())
    if raw_tracked is None:
        return False, set(), []
    raw_unignored = _run_safe_git_ls_files(project_root, ("--cached", "--others", "--exclude-per-directory=.gitignore"))
    if raw_unignored is None:
        return False, set(), []

    excl_res = excluded_run_dir.resolve(strict=False) if excluded_run_dir is not None else None

    def _filter_entries(raw_list: list[str]) -> list[tuple[str, Path]]:
        seen: set[str] = set()
        valid: list[tuple[str, Path]] = []
        for rel_str in raw_list:
            if is_excluded_audit_path(rel_str):
                continue
            try:
                fpath = resolve_safe_repo_file(project_root, rel_str, must_exist=True)
            except ValueError:
                continue
            if fpath.name.lower() in ALLOWED_IN_REPO_RUN_DIRS or is_reparse_or_symlink(fpath):
                continue
            if excl_res is not None and fpath.resolve(strict=False).is_relative_to(excl_res):
                continue
            rel_posix = fpath.relative_to(project_root).as_posix()
            if rel_posix not in seen:
                seen.add(rel_posix)
                valid.append((rel_posix, fpath))
        valid.sort(key=lambda item: item[0])
        return valid

    tracked_files = _filter_entries(raw_tracked)
    audited_files = _filter_entries([*raw_tracked, *raw_unignored])
    return True, {rel for rel, _ in tracked_files}, audited_files


def iter_audited_repo_files(
    project_root: Path,
    excluded_run_dir: Path | None = None,
    prefer_git: bool = True,
) -> tuple[str, list[tuple[str, Path]]]:
    if prefer_git:
        git_ok, _, git_files = list_safe_git_repo_state(project_root, excluded_run_dir=excluded_run_dir)
        if git_ok:
            return "git_ls_files", git_files
    return "fs_walk", iter_safe_repo_files(project_root, excluded_run_dir=excluded_run_dir)


def compute_manifest_from_files(files: list[tuple[str, Path]]) -> dict[str, str]:
    manifest: dict[str, str] = {}
    for rel_posix, fpath in files:
        try:
            sz = fpath.stat().st_size
            manifest[rel_posix] = compute_sha256_bytes(fpath.read_bytes()) if sz <= MAX_SOURCE_FILE_BYTES * 8 else f"size:{sz}"
        except OSError:
            continue
    return manifest


def compute_audited_repo_manifest(
    project_root: Path,
    excluded_run_dir: Path | None = None,
    prefer_git: bool = True,
) -> tuple[str, dict[str, str]]:
    mode, files = iter_audited_repo_files(project_root, excluded_run_dir=excluded_run_dir, prefer_git=prefer_git)
    return mode, compute_manifest_from_files(files)


def compute_manifest_digest_sha256(manifest: dict[str, str]) -> str:
    canonical = json.dumps(manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return compute_sha256_bytes(canonical)


def write_repo_manifest_artifact(
    run_dir: Path,
    project_root: Path,
    collection_mode: str,
    manifest: dict[str, str],
) -> str:
    """Записывает `<run_dir>/repo_manifest.json` и возвращает связующий `repo_manifest_digest_sha256`."""
    digest = compute_manifest_digest_sha256(manifest)
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_root": str(project_root),
        "collection_mode": collection_mode,
        "files_count": len(manifest),
        "repo_manifest_digest_sha256": digest,
        "repo_manifest_sha256": manifest,
    }
    atomic_write_json_stdlib(run_dir / REPO_MANIFEST_FILENAME, payload)
    return digest


def load_verified_manifest_files(
    run_dir: Path,
    project_root: Path,
    inv: dict[str, Any],
    errors: list[str],
) -> tuple[bool, frozenset[str]]:
    """Fail-Closed сверка `repo_manifest.json` и возврат белого списка файлов манифеста `audited_files`."""
    manifest_path = run_dir / REPO_MANIFEST_FILENAME
    prefer_git = True
    expected_map: dict[str, str] | None = None

    if os.path.lexists(manifest_path):
        try:
            m_obj = read_safe_json_artifact(manifest_path)
        except ValueError as exc:
            errors.append(f"REPO_MANIFEST_INVALID: ошибка чтения {REPO_MANIFEST_FILENAME} ({exc}).")
            return False, frozenset()
        raw_map = m_obj.get("repo_manifest_sha256")
        inv_digest = inv.get("repo_manifest_digest_sha256")
        if (
            m_obj.get("project_root") != inv.get("project_root")
            or not isinstance(raw_map, dict)
            or not all(isinstance(k, str) and isinstance(v, str) for k, v in raw_map.items())
        ):
            errors.append("REPO_MANIFEST_TAMPERED: несовпадение project_root или структуры repo_manifest.json.")
            return False, frozenset()
        actual_digest = compute_manifest_digest_sha256(raw_map)
        if not isinstance(inv_digest, str) or not inv_digest or inv_digest != actual_digest or m_obj.get("repo_manifest_digest_sha256") != actual_digest:
            errors.append("REPO_MANIFEST_TAMPERED: нарушена криптографическая привязка repo_manifest_digest_sha256.")
            return False, frozenset()
        prefer_git = m_obj.get("collection_mode") != "fs_walk"
        expected_map = raw_map
    elif isinstance(inv.get("repo_manifest_sha256"), dict):
        expected_map = inv["repo_manifest_sha256"]
        prefer_git = inv.get("manifest_collection_mode") == "git_ls_files"
    else:
        errors.append("REPO_MANIFEST_MISSING: отсутствует repo_manifest.json и встроенный манифест inventory.json.")
        return False, frozenset()

    allowed_files = frozenset(expected_map.keys())
    _, current_map = compute_audited_repo_manifest(project_root, excluded_run_dir=run_dir, prefer_git=prefer_git)
    if current_map != expected_map:
        errors.append(
            "AUDITED_REPO_MUTATED_DURING_AUDIT (REPO_MANIFEST_DRIFT): файлы проекта изменились относительно SHA-256 манифеста Волны 0."
        )
        return False, allowed_files
    return True, allowed_files


def verify_repo_manifest_integrity(run_dir: Path, project_root: Path, inv: dict[str, Any], errors: list[str]) -> bool:
    return load_verified_manifest_files(run_dir, project_root, inv, errors)[0]
