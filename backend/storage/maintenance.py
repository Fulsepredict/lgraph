"""
Безопасное обслуживание SQLite-хранилища Lgraph: очистка проектов-призраков и уплотнение WAL.

Почему проверки диска сделаны строго fail-safe:
Временная недоступность внешнего диска, сетевой шары UNC или блокировка каталога антивирусом/BitLocker
(`PermissionError`) никогда не должна приводить к удалению живого проекта и его архитектурных заметок.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from pathlib import Path

from backend.storage.schema import begin_immediate_transaction, open_sqlite_connection

_PROJECT_DATA_TABLES: tuple[str, ...] = (
    "nodes",
    "edges",
    "nodes_fts",
    "file_cache",
    "architectural_notes",
    "guardrail_rules",
    "projects",
)


def _is_unc_or_device_path(raw_path: str) -> bool:
    slashed = raw_path.replace("/", "\\")
    return slashed.startswith("\\\\") or slashed.startswith("\\??\\")


def _is_confirmed_missing_project_root(raw_root: str) -> bool:
    """
    Возвращает `True` строго когда локальный корень тома смонтирован, а `os.lstat(root_path)`
    подтверждает `FileNotFoundError` или `NotADirectoryError`.
    """
    cleaned = raw_root.strip()
    if not cleaned or "\x00" in cleaned or _is_unc_or_device_path(cleaned):
        return False

    root_path = Path(cleaned)
    if not root_path.is_absolute():
        return False

    anchor = root_path.anchor
    # Если съёмный или сетевой том отключён, пропускаем проект без удаления
    if not anchor or not os.path.isdir(anchor):
        return False

    try:
        os.lstat(cleaned)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        # PermissionError (WinError 5), блокировка антивируса/BitLocker или сбой I/O -> fail-safe пропуск
        return False
    return False


def prune_missing_projects_in_db(db_path: Path, exclude_project_id: str = "") -> list[str]:
    """
    Удаляет проекты, чьи локальные папки подтверждённо отсутствуют на диске, атомарно очищая
    все 7 таблиц графа и выполняя best-effort `PRAGMA wal_checkpoint(TRUNCATE)` строго после COMMIT.
    """
    if not db_path.is_file():
        return []

    excluded = str(exclude_project_id or "").strip()
    with closing(open_sqlite_connection(db_path)) as conn:
        rows = conn.execute("SELECT project_id, root_path FROM projects").fetchall()
        pruned_ids = sorted(
            {
                str(r["project_id"])
                for r in rows
                if str(r["project_id"] or "")
                and str(r["project_id"]) != excluded
                and _is_confirmed_missing_project_root(str(r["root_path"] or ""))
            }
        )
        if not pruned_ids:
            return []

        params = [(pid,) for pid in pruned_ids]
        with begin_immediate_transaction(conn):
            for table in _PROJECT_DATA_TABLES:
                conn.executemany(f"DELETE FROM {table} WHERE project_id = ?", params)

        # Уплотняем WAL строго после COMMIT и только при фактическом удалении проектов
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except sqlite3.Error:
            pass

    return pruned_ids
