"""
Сжатие и безопасная распаковка кэша AST-файлов (`file_cache.cached_payload_zlib`).

Почему вынесено в отдельный нижний модуль (`schema -> cache_codec`):
1. Разделяет ответственность сериализации/сжатия и удерживает `repository.py` / `queries.py` компактными.
2. Защищает процесс от decompression bomb через потоковое ограничение `MAX_DECOMPRESSED_CACHE_BYTES`
   и гарантирует безопасный fallback на `cached_payload_json` при чтении баз `v2.4.2`.
"""

from __future__ import annotations

import json
import sqlite3
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any

from backend.core.models import redact_inline_secrets
from backend.storage.schema import open_sqlite_connection

MAX_DECOMPRESSED_CACHE_BYTES: int = 16 * 1024 * 1024
_ZLIB_COMPRESSION_LEVEL: int = 6


def encode_cached_payload(payload: dict[str, Any] | str) -> bytes:
    """Кодирует словарь или готовую JSON-строку в `zlib` (без двойной сериализации `str`)."""
    if payload is None:
        raw_text = "{}"
    elif isinstance(payload, str):
        raw_text = payload
    else:
        raw_text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return zlib.compress(raw_text.encode("utf-8"), level=_ZLIB_COMPRESSION_LEVEL)


def decode_cached_payload_text(raw_zlib: bytes | None, legacy_json: str | None) -> str:
    """
    Распаковывает `cached_payload_zlib` с жёстким лимитом `MAX_DECOMPRESSED_CACHE_BYTES`.
    При превышении лимита, обрыве потока или ошибке декодирования откатывается на `legacy_json or "{}"`.
    """
    fallback = legacy_json if isinstance(legacy_json, str) and legacy_json else "{}"
    if isinstance(raw_zlib, (bytes, bytearray, memoryview)) and len(raw_zlib) > 0:
        try:
            decompressor = zlib.decompressobj()
            out = decompressor.decompress(bytes(raw_zlib), MAX_DECOMPRESSED_CACHE_BYTES + 1)
            if (
                len(out) <= MAX_DECOMPRESSED_CACHE_BYTES
                and not decompressor.unconsumed_tail
                and decompressor.eof
            ):
                return out.decode("utf-8")
        except (zlib.error, UnicodeDecodeError):
            pass
    return fallback


def decode_cached_payload_dict(raw_zlib: bytes | None, legacy_json: str | None) -> dict[str, Any]:
    """Декодирует кэшированный payload в словарь; при битом JSON возвращает пустой `{}`."""
    text = decode_cached_payload_text(raw_zlib, legacy_json)
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def load_file_cache_payloads_in_db(db_path: Path, project_id: str) -> dict[str, dict[str, Any]]:
    """
    Загружает распакованные payload-словари `file_cache` проекта.
    На немигрированных БД `v2.4.2` (без колонки `cached_payload_zlib`) прозрачно падает на legacy-колонку.
    """
    with closing(open_sqlite_connection(db_path)) as conn:
        try:
            rows = conn.execute(
                "SELECT rel_path, cached_payload_zlib, cached_payload_json FROM file_cache WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            has_zlib = True
        except sqlite3.OperationalError:
            rows = conn.execute(
                "SELECT rel_path, cached_payload_json FROM file_cache WHERE project_id = ?",
                (project_id,),
            ).fetchall()
            has_zlib = False

    payloads: dict[str, dict[str, Any]] = {}
    for r in rows:
        raw_zlib = r["cached_payload_zlib"] if has_zlib else None
        payloads[str(r["rel_path"])] = decode_cached_payload_dict(raw_zlib, r["cached_payload_json"])
    return payloads


def redact_payload_values(obj: Any) -> tuple[Any, bool]:
    """Гарантирует отсутствие сырых секретов в любых строковых полях AST-кэша перед `json.dumps`."""
    if isinstance(obj, str):
        return redact_inline_secrets(obj)
    if isinstance(obj, (list, tuple)):
        pairs = [redact_payload_values(x) for x in obj]
        return [v for v, _ in pairs], any(f for _, f in pairs)
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        found = False
        for k, val in obj.items():
            v, f = (val, False) if k in ("node_type", "risk_level", "lang") else redact_payload_values(val)
            out[k], found = v, (found or f)
        return out, found
    return obj, False
