"""
Листовой `100% stdlib-only` пакет констант и атомарной записи `prod-fortress-auditor v2.1.0`.

Почему здесь `0` импортов из `backend.*` и соседних модулей:
1. Воркер `sandbox` импортирует `fortress_audit.sandbox_harness`, не загружая `backend` в `sys.modules`,
   чтобы никогда не конфликтовать с пакетом `backend/` проверяемого внешнего проекта.
2. Листовой `__init__.py` гарантирует отсутствие циклов при относительных импортах `from . import ...`.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path
from typing import Any

FORTRESS_AUDITOR_VERSION: str = "2.1.0"
SCHEMA_VERSION: str = "2.0.0"
TOTAL_CATALOG_ITEMS: int = 352
MAX_EVIDENCE_LINE_SPAN: int = 60

ALLOWED_IN_REPO_RUN_DIRS: frozenset[str] = frozenset(
    {"_fortress_audit", ".fortress_audit", ".fortress_audit_runs"}
)

IGNORED_SCAN_DIRS: frozenset[str] = (
    frozenset(
        {
            ".git", ".hg", ".svn", ".agent", ".agents", ".idea", ".vscode", "node_modules",
            ".venv", "venv", "env", "__pycache__", ".pytest_cache", ".mypy_cache",
            ".ruff_cache", "dist", "dist-electron", "build", "out", "release",
            "coverage", "htmlcov", ".next", ".nuxt", ".lgraph_runtime", "storage_data",
            ".local_runtime", ".fortress_runtime", ".dojo_runtime", ".cache", ".tox",
            ".nox", ".coverage", ".parcel-cache", ".turbo", ".vercel", ".svelte-kit",
        }
    )
    | ALLOWED_IN_REPO_RUN_DIRS
)

VALID_STATUSES: frozenset[str] = frozenset({"PASS", "FAIL", "NA", "NEEDS_VPS"})
SEVERITY_RANK: dict[str, int] = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}
VALID_SEVERITIES: frozenset[str] = frozenset(SEVERITY_RANK.keys())

BLOCKING_MEDIUM_CONTOURS: frozenset[str] = frozenset(
    {"security", "telegram", "payments", "ai_budget", "concurrency", "database", "load_stability"}
)
BLOCKING_CONTOURS: frozenset[str] = BLOCKING_MEDIUM_CONTOURS | frozenset({"general"})

VALID_EVIDENCE_KINDS: frozenset[str] = frozenset({"code", "config", "vps_or_config", "vps_only"})
PROBE_CATEGORIES: frozenset[str] = frozenset(
    {
        "none",
        "auth_tamper",
        "idor_bola",
        "concurrency_race",
        "idempotency_replay",
        "external_timeout_compensation",
        "load_and_loop_lag",
    }
)
ACTIVE_PROBE_CATEGORIES_SET: frozenset[str] = PROBE_CATEGORIES - frozenset({"none"})

COMPONENT_FLAG_KEYS: tuple[str, ...] = (
    "has_http_endpoints",
    "has_telegram_bot",
    "has_miniapp",
    "has_payments",
    "has_llm_ai",
    "has_docker",
    "has_frontend",
    "has_graphql",
    "has_grpc",
    "has_multitenancy",
    "has_email_smtp",
    "has_file_uploads",
    "has_websockets",
)

SHARD_SPECS: tuple[tuple[str, str, int], ...] = (
    ("shard_01", "shard_01_inventory_arch.json", 39),
    ("shard_02", "shard_02_auth_access.json", 29),
    ("shard_03", "shard_03_input_api.json", 34),
    ("shard_04", "shard_04_headers_secrets.json", 31),
    ("shard_05", "shard_05_telegram_miniapp.json", 35),
    ("shard_06", "shard_06_payments_ai.json", 28),
    ("shard_07", "shard_07_db_tenancy_int.json", 37),
    ("shard_08", "shard_08_infra_supply_wext.json", 44),
    ("shard_09", "shard_09_perf_test_ops.json", 42),
    ("shard_10", "shard_10_frontend_pub_dr.json", 33),
)
SHARD_IDS: tuple[str, ...] = tuple(spec[0] for spec in SHARD_SPECS)

DOMAIN_SHARD_BUNDLES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("dom-1", ("shard_01", "shard_02", "shard_03")),
    ("dom-2", ("shard_04", "shard_10")),
    ("dom-3", ("shard_05", "shard_06")),
    ("dom-4", ("shard_07", "shard_08", "shard_09")),
)

DOCKER_VPS_RULE_IDS: frozenset[str] = frozenset(
    {"INFRA-10", "INFRA-13", "INFRA-14", "INFRA-15", "INFRA-16"}
)
SUPPORTED_VPS_ONLY_IDS: frozenset[str] = frozenset(
    {"INFRA-01", "INFRA-03", "INFRA-04", "INFRA-05", "OPS-09", "OPS-11"}
)
SUPPORTED_VPS_OR_CONFIG_IDS: frozenset[str] = DOCKER_VPS_RULE_IDS | frozenset(
    {"INFRA-02", "INFRA-06", "INFRA-07", "DB-18", "OPS-05"}
)
SUPPORTED_VPS_RULE_IDS: frozenset[str] = SUPPORTED_VPS_ONLY_IDS | SUPPORTED_VPS_OR_CONFIG_IDS
VALID_VPS_COLLECTION_STATUSES: frozenset[str] = frozenset({"ok", "permission_denied", "tool_missing"})

VERDICT_RELEASE_BLOCKED: str = "RELEASE_BLOCKED"
VERDICT_REPO_READY_PENDING_VPS: str = "REPO_READY_PENDING_VPS"
VERDICT_FORTRESS_CERTIFIED: str = "FORTRESS_CERTIFIED"


def _is_stdlib_link_or_reparse(target: Path) -> bool:
    try:
        st = os.lstat(target)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if not (attrs & 0x0400):
        return False
    tag = int(getattr(st, "st_reparse_tag", 0) or 0)
    return tag == 0 or bool(tag & 0x20000000) or tag == 0x8000001B


def atomic_write_json_stdlib(path: Path, payload: Any) -> None:
    """Атомарно записывает JSON (`pid` + `thread_id` в `.tmp`, `flush` + `fsync` + `close` до `os.replace`)."""
    target = Path(path)
    if os.path.lexists(target) and _is_stdlib_link_or_reparse(target):
        raise ValueError(f"Отклонено по безопасности: целевой JSON-файл является симлинком/Junction ({target}).")
    target.parent.mkdir(parents=True, exist_ok=True)
    if _is_stdlib_link_or_reparse(target.parent):
        raise ValueError(f"Отклонено по безопасности: родительский каталог является симлинком/Junction ({target.parent}).")

    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fh = None
    try:
        fh = open(tmp_path, "w", encoding="utf-8", newline="\n")
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
        fh.close()
        fh = None
        os.replace(tmp_path, target)
    except BaseException:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        try:
            if os.path.lexists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise
