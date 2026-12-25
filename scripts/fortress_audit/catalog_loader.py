"""
Загрузчик и строгий валидатор 10 шардов каталога `prod-fortress-auditor` (`352` уникальных пункта).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from backend.core.config import (
    _assert_no_reparse_in_chain,
    _normalize_win32_extended_local_path,
    is_reparse_or_symlink,
)

from . import (
    BLOCKING_CONTOURS,
    COMPONENT_FLAG_KEYS,
    PROBE_CATEGORIES,
    SCHEMA_VERSION,
    SHARD_SPECS,
    SUPPORTED_VPS_ONLY_IDS,
    SUPPORTED_VPS_OR_CONFIG_IDS,
    SUPPORTED_VPS_RULE_IDS,
    TOTAL_CATALOG_ITEMS,
    VALID_EVIDENCE_KINDS,
    VALID_SEVERITIES,
)

DEFAULT_CATALOG_DIR: Path = (
    Path(__file__).resolve().parents[2]
    / "antigravity-plugin"
    / "prod-fortress-auditor"
    / "skills"
    / "prod-fortress-auditor"
    / "references"
    / "catalog"
)
MAX_SHARD_JSON_BYTES: int = 2 * 1024 * 1024


def resolve_catalog_dir(catalog_dir: str | Path | None = None) -> Path:
    """Валидирует каталог шардов против пустых строк, `\\x00`, UNC и симлинков."""
    target = DEFAULT_CATALOG_DIR if catalog_dir is None else Path(str(catalog_dir).strip())
    raw_str = str(target).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Путь к каталогу шардов не может быть пустым или содержать нулевые байты.")
    norm_str = _normalize_win32_extended_local_path(raw_str)
    abs_dir = Path(os.path.abspath(norm_str))
    if not os.path.lexists(abs_dir) or is_reparse_or_symlink(abs_dir) or not abs_dir.is_dir():
        raise ValueError(f"Каталог шардов не найден или является симлинком: {abs_dir}")
    _assert_no_reparse_in_chain(abs_dir, existing_only=False, label="catalog_dir")
    return Path(_normalize_win32_extended_local_path(str(abs_dir.resolve(strict=True))))


def _validate_catalog_item(item: Any, expected_shard_id: str, seen_ids: set[str]) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError(f"Элемент каталога в {expected_shard_id} обязан быть JSON-объектом.")
    item_id = item.get("id")
    if not isinstance(item_id, str) or not item_id.strip():
        raise ValueError(f"Пустой id элемента в {expected_shard_id}.")
    item_id = item_id.strip()
    if item_id in seen_ids:
        raise ValueError(f"Дублирующийся ID в каталоге: {item_id}")
    if item.get("shard_id") != expected_shard_id:
        raise ValueError(f"Несовпадение shard_id у {item_id}: {item.get('shard_id')!r} != {expected_shard_id!r}")

    for text_field in ("section", "title_ru", "verify_hint_ru"):
        val = item.get(text_field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"У пункта {item_id} пустое обязательное поле {text_field}.")

    sev = item.get("severity_default")
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"Недопустимый severity_default у {item_id}: {sev!r}")
    contour = item.get("blocking_contour")
    if contour not in BLOCKING_CONTOURS:
        raise ValueError(f"Недопустимый blocking_contour у {item_id}: {contour!r}")
    ev_kind = item.get("evidence_kind")
    if ev_kind not in VALID_EVIDENCE_KINDS:
        raise ValueError(f"Недопустимый evidence_kind у {item_id}: {ev_kind!r}")
    probe_cat = item.get("required_probe_category")
    if probe_cat not in PROBE_CATEGORIES:
        raise ValueError(f"Недопустимый required_probe_category у {item_id}: {probe_cat!r}")
    comp_flag = item.get("component_flag")
    if comp_flag is not None and comp_flag not in COMPONENT_FLAG_KEYS:
        raise ValueError(f"Недопустимый component_flag у {item_id}: {comp_flag!r}")

    # Инвариант P2-2: серверные пункты не могут требовать локальных проб песочницы
    if ev_kind in {"vps_only", "vps_or_config"}:
        if probe_cat != "none":
            raise ValueError(
                f"Нарушение P2-2 у {item_id}: для evidence_kind={ev_kind!r} required_probe_category обязан быть 'none'."
            )
        if item_id not in SUPPORTED_VPS_RULE_IDS:
            raise ValueError(f"VPS-пункт {item_id} отсутствует в SUPPORTED_VPS_RULE_IDS.")
        if ev_kind == "vps_only" and item_id not in SUPPORTED_VPS_ONLY_IDS:
            raise ValueError(f"Пункт {item_id} с evidence_kind='vps_only' не входит в SUPPORTED_VPS_ONLY_IDS.")
        if ev_kind == "vps_or_config" and item_id not in SUPPORTED_VPS_OR_CONFIG_IDS:
            raise ValueError(f"Пункт {item_id} с evidence_kind='vps_or_config' не входит в SUPPORTED_VPS_OR_CONFIG_IDS.")
    elif item_id in SUPPORTED_VPS_RULE_IDS:
        raise ValueError(
            f"Пункт {item_id} входит в SUPPORTED_VPS_RULE_IDS, но имеет локальный evidence_kind={ev_kind!r}."
        )

    seen_ids.add(item_id)
    return item


def load_full_catalog(catalog_dir: str | Path | None = None) -> dict[str, Any]:
    """Загружает все 10 шардов и проверяет полноту `352` уникальных ID и замкнутость VPS-правил."""
    cdir = resolve_catalog_dir(catalog_dir)
    shards: dict[str, dict[str, Any]] = {}
    items_by_id: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()
    vps_catalog_ids: set[str] = set()

    for shard_id, filename, expected_count in SHARD_SPECS:
        fpath = cdir / filename
        if not os.path.lexists(fpath) or is_reparse_or_symlink(fpath) or not fpath.is_file():
            raise ValueError(f"Шард каталога не найден или небезопасен: {fpath}")
        if fpath.stat().st_size > MAX_SHARD_JSON_BYTES:
            raise ValueError(f"Превышен лимит размера шарда каталога: {fpath}")
        try:
            shard_obj = json.loads(fpath.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Ошибка чтения JSON шарда {fpath}: {exc}") from exc
        if not isinstance(shard_obj, dict) or shard_obj.get("shard_id") != shard_id:
            raise ValueError(f"Некорректный заголовок shard_id в {fpath}")
        raw_items = shard_obj.get("items")
        if not isinstance(raw_items, list) or len(raw_items) != expected_count:
            actual_len = len(raw_items) if isinstance(raw_items, list) else -1
            raise ValueError(
                f"Шард {shard_id} ({filename}) содержит {actual_len} пунктов вместо ожидаемых {expected_count}."
            )
        validated_items: list[dict[str, Any]] = []
        for raw_item in raw_items:
            valid_item = _validate_catalog_item(raw_item, shard_id, seen_ids)
            validated_items.append(valid_item)
            items_by_id[valid_item["id"]] = valid_item
            if valid_item["evidence_kind"] in {"vps_only", "vps_or_config"}:
                vps_catalog_ids.add(valid_item["id"])
        shards[shard_id] = {
            "shard_id": shard_id,
            "filename": filename,
            "title_ru": str(shard_obj.get("title_ru") or shard_id),
            "items": validated_items,
        }

    if len(items_by_id) != TOTAL_CATALOG_ITEMS:
        raise ValueError(f"Каталог содержит {len(items_by_id)} пунктов вместо {TOTAL_CATALOG_ITEMS}.")
    if not (vps_catalog_ids <= SUPPORTED_VPS_RULE_IDS):
        raise ValueError(f"Неподдерживаемые VPS ID в каталоге: {sorted(vps_catalog_ids - SUPPORTED_VPS_RULE_IDS)}")

    return {
        "schema_version": SCHEMA_VERSION,
        "catalog_dir": str(cdir),
        "total_items": len(items_by_id),
        "shards": shards,
        "items_by_id": items_by_id,
    }


def get_catalog_stats(catalog_dir: str | Path | None = None) -> dict[str, Any]:
    """Возвращает сводную статистику каталога для CLI `catalog-stats`."""
    loaded = load_full_catalog(catalog_dir)
    items_by_id: dict[str, dict[str, Any]] = loaded["items_by_id"]
    probe_counts: dict[str, int] = {}
    contour_counts: dict[str, int] = {}
    evidence_kind_counts: dict[str, int] = {}
    for item in items_by_id.values():
        pcat = item["required_probe_category"]
        probe_counts[pcat] = probe_counts.get(pcat, 0) + 1
        cnt = item["blocking_contour"]
        contour_counts[cnt] = contour_counts.get(cnt, 0) + 1
        ek = item["evidence_kind"]
        evidence_kind_counts[ek] = evidence_kind_counts.get(ek, 0) + 1

    return {
        "schema_version": SCHEMA_VERSION,
        "catalog_dir": loaded["catalog_dir"],
        "total_items": loaded["total_items"],
        "shard_counts": {sid: len(sdata["items"]) for sid, sdata in loaded["shards"].items()},
        "evidence_kind_counts": evidence_kind_counts,
        "probe_category_counts": probe_counts,
        "blocking_contour_counts": contour_counts,
        "vps_rule_ids": sorted(
            item_id for item_id, item in items_by_id.items() if item["evidence_kind"] in {"vps_only", "vps_or_config"}
        ),
    }
