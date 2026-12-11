"""
Контроль актуальности файлов проекта на диске (`is_project_disk_dirty`) и сбор исходников.

Почему проверка вынесена отдельно и опирается на метаданные файловой системы (`mtime_ns + size_bytes`):
1. Когда ИИ-агент работает через MCP без открытого десктопного окна Lgraph, фоновый Watchdog
   не запущен. Быстрая сверка метаданных таблицы каталогов NTFS занимает ~2–4 мс на 150+ файлах
   без чтения самих файлов и гарантирует, что агент никогда не получит устаревший граф после правок.
2. Выделение обхода дерева в отдельный модуль удерживает `scanner.py` компактным (`<= 350` строк).
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from pathlib import Path

from backend.core.config import (
    BINARY_OR_SKIPPED_EXTENSIONS,
    MAX_SOURCE_FILE_BYTES,
    PARSER_SCHEMA_VERSION,
    is_reparse_or_symlink,
    should_ignore_dir,
)
from backend.core.models import normalize_rel_path
from backend.storage.repository import GraphRepository

PY_EXTENSIONS: frozenset[str] = frozenset({".py"})
JS_TS_EXTENSIONS: frozenset[str] = frozenset({".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx"})
CONFIG_WATCH_FILES: tuple[str, ...] = ("lgraph.yaml", ".lgraphignore", ".projectgraphignore")
TS_CONFIG_WATCH_DIRS: tuple[str, ...] = ("", "frontend", "client", "web", "app")
TS_CONFIG_WATCH_FILES: tuple[str, ...] = ("tsconfig.app.json", "tsconfig.json", "jsconfig.json")

_MINIFIED_JS_SUFFIXES: tuple[str, ...] = (".min.js", ".min.mjs", ".bundle.js")
_MINIFIED_JS_PROBE_EXTS: frozenset[str] = frozenset({".js", ".mjs", ".cjs"})
_HASHED_JS_CHUNK_RE = re.compile(
    r"(?i)(?:/|^)assets/(?:index|vendor|chunk|app)-([A-Za-z0-9_-]{6,})\.(?:m?js)$"
)
MINIFIED_JS_MIN_BYTES: int = 20_480
MINIFIED_JS_PROBE_BYTES: int = 4096
MINIFIED_JS_MAX_AVG_LINE: float = 400.0


def is_minified_or_generated_js(rel_path: str, fpath: Path, size_bytes: int) -> bool:
    """
    Отсекает минифицированные и сгенерированные JS-бандлы (`*.min.js`, `*.bundle.js`,
    `**/assets/www/**`, Vite/Webpack-чанки с хэшем и крупные однострочники `> 20 КБ`).
    """
    norm = normalize_rel_path(rel_path)
    lower = norm.lower()
    if lower.endswith(_MINIFIED_JS_SUFFIXES) or "/assets/www/" in f"/{lower}":
        return True

    m = _HASHED_JS_CHUNK_RE.search(norm)
    if m:
        chunk_hash = m.group(1)
        has_digit = any(ch.isdigit() for ch in chunk_hash)
        has_mixed_case = any(ch.isupper() for ch in chunk_hash) and any(ch.islower() for ch in chunk_hash)
        if has_digit or has_mixed_case:
            return True

    if fpath.suffix.lower() in _MINIFIED_JS_PROBE_EXTS and size_bytes > MINIFIED_JS_MIN_BYTES:
        try:
            with fpath.open("rb") as fh:
                # Берём пробу из середины файла, чтобы обойти многострочные лицензионные баннеры в шапке
                fh.seek(max(0, size_bytes // 2 - MINIFIED_JS_PROBE_BYTES // 2))
                sample = fh.read(MINIFIED_JS_PROBE_BYTES)
        except OSError:
            return False
        if sample:
            avg_line_len = len(sample) / max(1, sample.count(b"\n") + 1)
            if avg_line_len > MINIFIED_JS_MAX_AVG_LINE:
                return True
    return False


def load_ignore_globs(project_root: Path) -> list[str]:
    """Читает пользовательские маски исключений из `.lgraphignore` и `.projectgraphignore`."""
    globs: list[str] = []
    for ignore_name in (".projectgraphignore", ".lgraphignore"):
        p = project_root / ignore_name
        if p.is_file() and not is_reparse_or_symlink(p):
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line in lines:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    globs.append(stripped)
    return globs


def compute_config_fingerprint_ns(project_root: Path) -> int:
    """
    Вычисляет компактный 56-битный отпечаток метаданных `lgraph.yaml`, файлов исключений
    и конфигов алиасов `tsconfig*.json` / `jsconfig.json` (синхронно с `import_resolver.py`).
    """
    hasher = hashlib.blake2b(digest_size=7)
    for name in CONFIG_WATCH_FILES:
        cfg_file = project_root / name
        if cfg_file.is_file() and not is_reparse_or_symlink(cfg_file):
            try:
                st = cfg_file.stat()
                hasher.update(f"{name}:{st.st_mtime_ns}:{st.st_size};".encode("utf-8"))
            except OSError:
                hasher.update(f"{name}:err;".encode("utf-8"))
        else:
            hasher.update(f"{name}:missing;".encode("utf-8"))

    for sub in TS_CONFIG_WATCH_DIRS:
        cfg_dir = (project_root / sub) if sub else project_root
        dir_ok = cfg_dir.is_dir() and not is_reparse_or_symlink(cfg_dir)
        for cfg_name in TS_CONFIG_WATCH_FILES:
            key = f"{sub}/{cfg_name}" if sub else cfg_name
            if not dir_ok:
                hasher.update(f"{key}:missing;".encode("utf-8"))
                continue
            cfg_file = cfg_dir / cfg_name
            if cfg_file.is_file() and not is_reparse_or_symlink(cfg_file):
                try:
                    st = cfg_file.stat()
                    hasher.update(f"{key}:{st.st_mtime_ns}:{st.st_size};".encode("utf-8"))
                except OSError:
                    hasher.update(f"{key}:err;".encode("utf-8"))
            else:
                hasher.update(f"{key}:missing;".encode("utf-8"))

    return int.from_bytes(hasher.digest(), byteorder="big", signed=False)


def iter_trackable_source_files(
    project_root: Path, ignore_globs: list[str]
) -> list[tuple[str, Path, int, int]]:
    """
    Обходит дерево проекта и возвращает отсортированный список отслеживаемых исходников:
    `(rel_path, full_path, mtime_ns, size_bytes)`.
    """
    collected: list[tuple[str, Path, int, int]] = []
    for dirpath, dirnames, filenames in os.walk(project_root, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if not should_ignore_dir(d) and not is_reparse_or_symlink(cur_dir / d)
        ]

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            ext = fpath.suffix.lower()
            if ext in BINARY_OR_SKIPPED_EXTENSIONS:
                continue
            if ext not in PY_EXTENSIONS and ext not in JS_TS_EXTENSIONS:
                continue
            if is_reparse_or_symlink(fpath):
                continue

            try:
                st = fpath.stat()
            except OSError:
                continue
            if st.st_size > MAX_SOURCE_FILE_BYTES:
                continue

            rel_path = normalize_rel_path(str(fpath.relative_to(project_root)))
            if ignore_globs and any(fnmatch.fnmatch(rel_path, g) for g in ignore_globs):
                continue
            if is_minified_or_generated_js(rel_path, fpath, int(st.st_size)):
                continue

            collected.append((rel_path, fpath, int(st.st_mtime_ns), int(st.st_size)))

    return collected


def is_project_disk_dirty(project_root: Path, repo: GraphRepository, project_id: str) -> bool:
    """
    За единицы миллисекунд проверяет, изменились ли на диске исходные файлы или `lgraph.yaml`
    с момента последней индексации проекта в SQLite.
    """
    proj = repo.get_project(project_id)
    if not proj:
        return True
    if int(proj.get("index_revision") or 0) == 0 or int(proj.get("is_stale") or 0) == 1:
        return True

    current_cfg_fp = compute_config_fingerprint_ns(project_root)
    if int(proj.get("config_mtime_ns") or 0) != current_cfg_fp:
        return True

    cached_map = repo.get_file_cache_metadata_map(project_id)
    ignore_globs = load_ignore_globs(project_root)
    disk_files = iter_trackable_source_files(project_root, ignore_globs)

    if len(disk_files) != len(cached_map):
        return True

    for rel_path, _fpath, mtime_ns, size_bytes in disk_files:
        row = cached_map.get(rel_path)
        if row is None:
            return True
        if row.get("parser_version") != PARSER_SCHEMA_VERSION:
            return True
        cached_size = row.get("size_bytes")
        cached_mtime = row.get("mtime_ns")
        if cached_size is None or int(cached_size) != size_bytes:
            return True
        if cached_mtime is None or int(cached_mtime) != mtime_ns:
            return True

    return False
