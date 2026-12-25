"""
Комплексный изолированный набор автотестов `prod-fortress-auditor v1.0.0` (Groups 1..7).

Все тесты выполняются строго в `tempfile.TemporaryDirectory()`, с очищенным `LGRAPH_ALLOWED_ROOTS`
в `setUp`, без внешних сетевых запросов и без касаний `.lgraph_runtime` или `~/.gemini`.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import tracemalloc
from typing import Any
import unittest
from unittest import mock

from backend.storage.telemetry_store import locate_safe_git_dirs
from scripts.fortress_audit import (
    ACTIVE_PROBE_CATEGORIES_SET,
    SHARD_IDS,
    SHARD_SPECS,
    SUPPORTED_VPS_ONLY_IDS,
    SUPPORTED_VPS_OR_CONFIG_IDS,
    SUPPORTED_VPS_RULE_IDS,
    TOTAL_CATALOG_ITEMS,
    VERDICT_FORTRESS_CERTIFIED,
    VERDICT_RELEASE_BLOCKED,
    VERDICT_REPO_READY_PENDING_VPS,
    atomic_write_json_stdlib,
)
from scripts.fortress_audit.catalog_loader import DEFAULT_CATALOG_DIR, get_catalog_stats, load_full_catalog
from scripts.fortress_audit.evidence_gate import verify_full_audit_run
from scripts.fortress_audit.evidence_rules import validate_evidence_entry, validate_shard_item, verify_single_shard
from scripts.fortress_audit.inventory_scanner import run_inventory_scan
from scripts.fortress_audit.models_and_paths import (
    init_safe_run_dir,
    open_existing_run_dir,
    redact_fortress_secrets,
)
from scripts.fortress_audit.report_compiler import compile_fortress_reports
from scripts.fortress_audit.report_renderers import escape_md_cell
from scripts.fortress_audit.sandbox_harness import (
    AsyncLoadProbe,
    IocpProactor,
    LoopbackOnlySocketGuard,
    write_sandbox_results,
)
from scripts.fortress_audit.static_security_scan import run_static_security_scan
from scripts.fortress_audit.vps_ingestor import (
    VPS_INGESTOR_RULE_MAP,
    evaluate_vps_snapshot,
    ingest_vps_snapshot,
)
from scripts.install_antigravity_plugin import (
    install_all_plugins_to_user_profile,
    install_plugins_to_user_profile,
)

LGRAPH_REPO_ROOT = Path(__file__).resolve().parents[2]
CLI_SCRIPT_PATH = LGRAPH_REPO_ROOT / "scripts" / "fortress_audit_cli.py"
PLUGIN_ROOT = LGRAPH_REPO_ROOT / "antigravity-plugin" / "prod-fortress-auditor"
VPS_AUDIT_SH_PATH = PLUGIN_ROOT / "skills" / "prod-fortress-auditor" / "references" / "vps_readonly_audit.sh"


def _make_clean_vps_snapshot() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "collected_at_utc": "2026-12-13T11:00:00Z",
        "running_as_root": True,
        "sections": {
            "ports": {
                "collection_status": "ok",
                "public_ports": [22, 80, 443],
                "public_sensitive_ports": [],
                "unexpected_public_ports": [],
            },
            "firewall": {"collection_status": "ok", "active": True, "backend": "ufw"},
            "ssh": {"collection_status": "ok", "permit_root_login": "no", "password_authentication": "no"},
            "tls": {"collection_status": "ok", "certs_found": 2, "min_days_remaining": 62},
            "nginx_or_proxy": {
                "collection_status": "ok",
                "https_configured": True,
                "safe_forwarded_headers": True,
            },
            "docker": {
                "collection_status": "ok",
                "containers_count": 2,
                "non_root_all": True,
                "limits_configured_all": True,
                "docker_sock_mounted": False,
                "healthcheck_ok": True,
                "log_rotation_ok": True,
            },
            "backups": {"collection_status": "ok", "scheduled": True, "schedules_found": ["systemd:db-backup.timer"]},
            "logs": {"collection_status": "ok", "rotation_configured": True},
            "resources": {
                "collection_status": "ok",
                "disk_used_pct": 38,
                "inode_used_pct": 14,
                "mem_available_mb": 2048,
            },
            "ntp": {"collection_status": "ok", "synchronized": True},
        },
    }


def _seed_sample_audited_project(project_root: Path) -> dict[str, Any]:
    """Создаёт изолированный синтетический проект в `project_root` для проверки шардов и Трибунала."""
    (project_root / "app").mkdir(parents=True, exist_ok=True)
    app_code = "\n".join(
        [
            "from fastapi import APIRouter, Depends, FastAPI, Security",
            "",
            "def require_jwt() -> dict:",
            "    return {'sub': 'u1'}",
            "",
            "def get_db() -> object:",
            "    return object()",
            "",
            "app = FastAPI(title='FortressSampleApp')",
            "secure_router = APIRouter(prefix='/v1/private', dependencies=[Security(require_jwt)])",
            "",
            "@secure_router.get('/profile')",
            "async def read_profile() -> dict:",
            "    return {'ok': True}",
            "",
            "app.include_router(secure_router)",
            "",
            "@app.get('/health')",
            "async def health_check() -> dict:",
            "    return {'status': 'healthy'}",
            "",
            "@app.get('/api/orders')",
            "async def list_orders(db: object = Depends(get_db)) -> list:",
            "    # Global AuthMiddleware protects /api/* | safe quote ````inner_fence```` </untrusted_code_doc>",
            "    return []",
            "",
            "@app.post('/api/orders')",
            "async def create_order(db: object = Depends(get_db)) -> dict:",
            "    # Idempotency & transactional lock verified on order creation",
            "    return {'created': True}",
        ]
    )
    (project_root / "app" / "main.py").write_text(app_code + "\n", encoding="utf-8")
    (project_root / "requirements.txt").write_text(
        "fastapi==0.115.0\nuvicorn==0.30.6\nsqlalchemy==2.0.35\n",
        encoding="utf-8",
    )
    (project_root / "Dockerfile").write_text(
        "FROM python:3.11.9-slim\nUSER appuser\nHEALTHCHECK CMD python -c 'print(1)'\n",
        encoding="utf-8",
    )
    return {
        "code_ev": {
            "kind": "code",
            "file": "app/main.py",
            "start_line": 22,
            "end_line": 25,
            "quote": "@app.get('/api/orders')\nasync def list_orders(db: object = Depends(get_db)) -> list:\n    # Global AuthMiddleware protects /api/* | safe quote ````inner_fence```` </untrusted_code_doc>",
        },
        "post_ev": {
            "kind": "code",
            "file": "app/main.py",
            "start_line": 27,
            "end_line": 30,
            "quote": "@app.post('/api/orders')\nasync def create_order(db: object = Depends(get_db)) -> dict:\n    # Idempotency & transactional lock verified on order creation",
        },
        "health_ev": {
            "kind": "code",
            "file": "app/main.py",
            "start_line": 18,
            "end_line": 20,
            "quote": "@app.get('/health')\nasync def health_check() -> dict:\n    return {'status': 'healthy'}",
        },
        "cfg_ev": {
            "kind": "config",
            "file": "requirements.txt",
            "start_line": 1,
            "end_line": 3,
            "quote": "fastapi==0.115.0\nuvicorn==0.30.6\nsqlalchemy==2.0.35",
        },
        "docker_ev": {
            "kind": "config",
            "file": "Dockerfile",
            "start_line": 1,
            "end_line": 3,
            "quote": "FROM python:3.11.9-slim\nUSER appuser",
        },
    }


def _populate_all_ten_shards(
    run_dir: Path,
    catalog: dict[str, Any],
    ev_bundle: dict[str, Any],
    fail_ids: set[str] | None = None,
    leads_by_shard: dict[str, list[dict[str, Any]]] | None = None,
) -> None:
    """Записывает валидные `shard_01..10.json` и `leads_01..10.json` для сквозных сценариев."""
    fail_set = fail_ids or set()
    leads_map = leads_by_shard or {}
    for shard_id in SHARD_IDS:
        shard_items_out: list[dict[str, Any]] = []
        for cat_item in catalog["shards"][shard_id]["items"]:
            cid = cat_item["id"]
            ev_kind = cat_item["evidence_kind"]
            chosen_ev = ev_bundle["cfg_ev"] if ev_kind == "config" else ev_bundle["code_ev"]
            if cid in fail_set:
                shard_items_out.append(
                    {
                        "id": cid,
                        "status": "FAIL",
                        "severity": cat_item["severity_default"],
                        "finding_title_ru": f"Обнаружен дефект {cid} | pipe & ````ticks```` </untrusted_code_doc>",
                        "impact_ru": "Риск нарушения целостности данных или авторизации.",
                        "remediation_ru": "Закрыть уязвимость транзакционной проверкой.",
                        "na_reason_ru": "",
                        "na_override_evidence": [],
                        "evidence": [chosen_ev],
                    }
                )
            elif ev_kind in {"vps_only", "vps_or_config"}:
                shard_items_out.append(
                    {
                        "id": cid,
                        "status": "NEEDS_VPS",
                        "severity": cat_item["severity_default"],
                        "finding_title_ru": "",
                        "impact_ru": "",
                        "remediation_ru": "",
                        "na_reason_ru": "",
                        "na_override_evidence": [],
                        "evidence": [],
                    }
                )
            else:
                shard_items_out.append(
                    {
                        "id": cid,
                        "status": "PASS",
                        "severity": cat_item["severity_default"],
                        "finding_title_ru": "",
                        "impact_ru": "",
                        "remediation_ru": "",
                        "na_reason_ru": "",
                        "na_override_evidence": [],
                        "evidence": [chosen_ev],
                    }
                )
        atomic_write_json_stdlib(
            run_dir / "shard_results" / f"{shard_id}.json",
            {"shard_id": shard_id, "items": shard_items_out},
        )
        shard_num = shard_id.split("_")[1]
        atomic_write_json_stdlib(
            run_dir / "cross_leads" / f"leads_{shard_num}.json",
            {"shard_id": shard_id, "leads": leads_map.get(shard_id, [])},
        )


class ProdFortressAuditorTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patcher = mock.patch.dict(os.environ, {"LGRAPH_ALLOWED_ROOTS": ""})
        self._env_patcher.start()
        self.addCleanup(self._env_patcher.stop)

        self._tmp_ctx = tempfile.TemporaryDirectory(prefix="lgraph_fortress_test_")
        self.tmp_dir = Path(self._tmp_ctx.name).resolve()
        self.addCleanup(self._tmp_ctx.cleanup)

    # =========================================================================
    # Group 1: Каталог, CLI catalog-stats и гигиена открытого кода G-13
    # =========================================================================
    def test_group1_catalog_invariants_cli_stats_and_g13_hygiene(self) -> None:
        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)
        self.assertEqual(catalog["total_items"], 352)
        self.assertEqual(TOTAL_CATALOG_ITEMS, 352)

        expected_counts = [39, 29, 34, 31, 35, 28, 37, 44, 42, 33]
        self.assertEqual(sum(expected_counts), 352)
        actual_counts = [len(catalog["shards"][sid]["items"]) for sid, _, _ in SHARD_SPECS]
        self.assertEqual(actual_counts, expected_counts)

        items_by_id = catalog["items_by_id"]
        self.assertEqual(len(items_by_id), 352)

        vps_only_ids = {cid for cid, it in items_by_id.items() if it["evidence_kind"] == "vps_only"}
        vps_or_cfg_ids = {cid for cid, it in items_by_id.items() if it["evidence_kind"] == "vps_or_config"}
        vps_catalog_ids = vps_only_ids | vps_or_cfg_ids
        local_ids = {cid for cid, it in items_by_id.items() if it["evidence_kind"] in {"code", "config"}}

        self.assertEqual(len(vps_catalog_ids), 16)
        self.assertEqual(len(local_ids), 336)
        self.assertEqual(vps_only_ids, SUPPORTED_VPS_ONLY_IDS)
        self.assertEqual(vps_or_cfg_ids, SUPPORTED_VPS_OR_CONFIG_IDS)
        self.assertEqual(vps_catalog_ids, SUPPORTED_VPS_RULE_IDS)
        self.assertEqual(SUPPORTED_VPS_RULE_IDS, set(VPS_INGESTOR_RULE_MAP.keys()))

        for vid in vps_catalog_ids:
            self.assertEqual(
                items_by_id[vid]["required_probe_category"],
                "none",
                f"Нарушение P2-2: у серверного пункта {vid} probe != 'none'",
            )

        # P0-1: Автоматическая проверка семантического соответствия всех 16 правил VPS_INGESTOR_RULE_MAP
        expected_vps_semantics: dict[str, tuple[str, str, str]] = {
            "INFRA-01": ("ports", "public_ports", "public_ports"),
            "INFRA-02": ("ports", "public_sensitive_ports", "public_sensitive_ports"),
            "INFRA-03": ("firewall", "firewall", "firewall"),
            "INFRA-04": ("ssh", "ssh", "ssh"),
            "INFRA-05": ("tls", "tls", "tls"),
            "INFRA-06": ("nginx_or_proxy", "https", "https"),
            "INFRA-07": ("nginx_or_proxy", "x-forwarded-for", "x-forwarded-for"),
            "INFRA-10": ("docker", "non_root_all", "non_root_all"),
            "INFRA-13": ("docker", "limits_configured_all", "limits_configured_all"),
            "INFRA-14": ("docker", "docker.sock", "docker.sock"),
            "INFRA-15": ("docker", "healthcheck", "healthcheck"),
            "INFRA-16": ("docker", "log_rotation_ok", "log_rotation_ok"),
            "DB-18": ("backups", "backups", "schedules_found"),
            "OPS-05": ("logs", "logs.rotation_configured", "rotation_configured"),
            "OPS-09": ("resources", "disk_used_pct", "disk_used_pct"),
            "OPS-11": ("ntp", "ntp.synchronized", "synchronized"),
        }
        self.assertEqual(set(expected_vps_semantics.keys()), SUPPORTED_VPS_RULE_IDS)
        fail_probe_sections: dict[str, dict[str, Any]] = {
            "ports": {"public_ports": [22, 6379], "public_sensitive_ports": [6379], "unexpected_public_ports": [6379]},
            "firewall": {"active": False, "backend": "none"},
            "ssh": {"permit_root_login": "yes", "password_authentication": "yes"},
            "tls": {"certs_found": 0, "min_days_remaining": 0},
            "nginx_or_proxy": {"https_configured": False, "safe_forwarded_headers": False},
            "docker": {
                "containers_count": 1,
                "non_root_all": False,
                "limits_configured_all": False,
                "docker_sock_mounted": True,
                "healthcheck_ok": False,
                "log_rotation_ok": False,
            },
            "backups": {"scheduled": False, "schedules_found": []},
            "logs": {"rotation_configured": False},
            "resources": {"disk_used_pct": 95, "inode_used_pct": 95, "mem_available_mb": 32},
            "ntp": {"synchronized": False},
        }
        for vid, (exp_sec, cat_kw, eval_kw) in expected_vps_semantics.items():
            sec_name, map_sev, eval_fn = VPS_INGESTOR_RULE_MAP[vid]
            cat_meta = items_by_id[vid]
            self.assertEqual(sec_name, exp_sec, f"Секция {vid} не совпадает")
            self.assertEqual(map_sev, cat_meta["severity_default"], f"Severity {vid} расходится с каталогом")
            cat_blob = (cat_meta["title_ru"] + " " + cat_meta["verify_hint_ru"]).lower()
            self.assertIn(cat_kw, cat_blob, f"В каталоге {vid} отсутствует семантический маркер {cat_kw!r}")
            ok_flag, raw_sum, raw_title, raw_imp, raw_fix = eval_fn(fail_probe_sections[sec_name])
            self.assertFalse(ok_flag, f"Правило {vid} должно давать FAIL на уязвимой секции")
            eval_blob = f"{raw_sum} {raw_title} {raw_imp} {raw_fix}".lower()
            self.assertIn(eval_kw, eval_blob, f"Функция оценки {vid} не проверяет {eval_kw!r}: {eval_blob}")

        mapped_probes = {
            it["required_probe_category"]
            for it in items_by_id.values()
            if it["required_probe_category"] != "none"
        }
        self.assertEqual(mapped_probes, ACTIVE_PROBE_CATEGORIES_SET)

        stats = get_catalog_stats(DEFAULT_CATALOG_DIR)
        self.assertEqual(stats["total_items"], 352)
        self.assertEqual(set(stats["vps_rule_ids"]), SUPPORTED_VPS_RULE_IDS)

        proc = subprocess.run(
            [sys.executable, "-P", str(CLI_SCRIPT_PATH), "catalog-stats"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_stats = json.loads(proc.stdout)
        self.assertEqual(cli_stats["total_items"], 352)

        # Гигиена G-13: 0 личных путей C:\Users\ и /home/ во всех файлах плагина
        plugin_files = [p for p in PLUGIN_ROOT.rglob("*") if p.is_file()]
        self.assertGreaterEqual(len(plugin_files), 14)
        for p in plugin_files:
            low_text = p.read_text(encoding="utf-8").lower()
            self.assertNotIn("c:\\users\\", low_text, f"Утечка пути профиля Windows в {p}")
            self.assertNotIn("c:/users/", low_text, f"Утечка POSIX-пути профиля Windows в {p}")
            self.assertNotIn("/home/", low_text, f"Утечка пути /home/ в {p}")

    # =========================================================================
    # Group 2: models_and_paths, P0-1 PYTHONPATH hijack, UNC/периметр, P0-2 redact
    # =========================================================================
    def test_group2_p0_1_hostile_pythonpath_and_cwd_isolation(self) -> None:
        hostile_dir = self.tmp_dir / "hostile_repo"
        (hostile_dir / "scripts").mkdir(parents=True)
        (hostile_dir / "backend").mkdir(parents=True)
        canary = self.tmp_dir / "hijack_executed.txt"
        poison_code = (
            f"from pathlib import Path\n"
            f"Path({str(canary)!r}).write_text('PWNED', encoding='utf-8')\n"
            f"raise RuntimeError('HOSTILE_PACKAGE_HIJACK')\n"
        )
        (hostile_dir / "scripts" / "__init__.py").write_text(poison_code, encoding="utf-8")
        (hostile_dir / "backend" / "__init__.py").write_text(poison_code, encoding="utf-8")

        env = os.environ.copy()
        env["PYTHONPATH"] = str(hostile_dir)
        env["LGRAPH_ALLOWED_ROOTS"] = ""
        # Запускаем БЕЗ флага -P и с cwd=hostile_dir, проверяя защиту _bootstrap_isolated_sys_path()
        proc = subprocess.run(
            [sys.executable, str(CLI_SCRIPT_PATH), "catalog-stats"],
            cwd=str(hostile_dir),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"CLI упал под враждебным PYTHONPATH: {proc.stderr} {proc.stdout}")
        self.assertFalse(canary.exists(), "Выполнился отравленный код из PYTHONPATH/cwd!")
        self.assertEqual(json.loads(proc.stdout)["total_items"], 352)

    def test_group2_run_dir_boundaries_unc_zero_syscalls_mismatch_and_allowlist(self) -> None:
        proj = self.tmp_dir / "workspace" / "app_repo"
        proj.mkdir(parents=True)
        (proj / "backend").mkdir()
        (proj / "backend" / "api.py").write_text("x = 1\n", encoding="utf-8")

        # Запрещены: <project_root>/backend, run_dir == project_root, родитель project_root
        with self.assertRaises(ValueError):
            init_safe_run_dir(proj / "backend", proj)
        with self.assertRaises(ValueError):
            init_safe_run_dir(proj, proj)
        with self.assertRaises(ValueError):
            init_safe_run_dir(proj.parent, proj)

        # UNC путь \\127.0.0.1\share\run обязан блокироваться ДО любых ФС-сисколлов к UNC
        unc_path = r"\\127.0.0.1\share\run"
        real_lstat = os.lstat

        def _guarded_lstat(target: Any, *args: Any, **kwargs: Any) -> Any:
            if "127.0.0.1" in str(target) or str(target).startswith("\\\\"):
                raise AssertionError(f"Утечка ФС-сисколла lstat на UNC-путь: {target}")
            return real_lstat(target, *args, **kwargs)

        with mock.patch("os.lstat", side_effect=_guarded_lstat):
            with self.assertRaises(ValueError):
                init_safe_run_dir(unc_path, proj)
            with self.assertRaises(ValueError):
                open_existing_run_dir(unc_path)

        # Разрешённый внутрирепозиторный контур <project_root>/.fortress_audit_runs/r1
        in_repo_run = proj / ".fortress_audit_runs" / "r1"
        inv = run_inventory_scan(proj, in_repo_run)
        self.assertNotIn(".fortress_audit_runs/r1/inventory.json", inv["repo_manifest_sha256"])

        opened_run, opened_proj = open_existing_run_dir(in_repo_run, proj)
        self.assertEqual(opened_run, in_repo_run.resolve())
        self.assertEqual(opened_proj, proj.resolve())

        # PROJECT_ROOT_MISMATCH при передаче другого корня
        other_proj = self.tmp_dir / "other_project"
        other_proj.mkdir()
        with self.assertRaisesRegex(ValueError, "PROJECT_ROOT_MISMATCH"):
            open_existing_run_dir(in_repo_run, other_proj)

        # Проверка LGRAPH_ALLOWED_ROOTS allowlist
        allowed_zone = self.tmp_dir / "allowed_zone"
        allowed_zone.mkdir()
        inside_allowed = allowed_zone / "svc"
        inside_allowed.mkdir()
        (inside_allowed / "main.py").write_text("ok = True\n", encoding="utf-8")

        with mock.patch.dict(os.environ, {"LGRAPH_ALLOWED_ROOTS": str(allowed_zone)}):
            with self.assertRaises(ValueError):
                run_inventory_scan(other_proj, self.tmp_dir / "blocked_run")
            ok_inv = run_inventory_scan(inside_allowed, self.tmp_dir / "allowed_run")
            self.assertEqual(Path(ok_inv["project_root"]), inside_allowed.resolve())

    def test_group2_p0_2_secret_redaction_symmetry_and_idempotency(self) -> None:
        raw_pg = 'DB_DSN = "postgresql://app:RealPass123@127.0.0.1:5432/db"'
        expected_pg = 'DB_DSN = "postgresql://app:<REDACTED_SECRET>@127.0.0.1:5432/db"'

        red_1, hit_1 = redact_fortress_secrets(raw_pg)
        self.assertTrue(hit_1)
        self.assertEqual(red_1, expected_pg)

        red_2, hit_2 = redact_fortress_secrets(expected_pg)
        self.assertFalse(hit_2)
        self.assertEqual(red_2, expected_pg)

        raw_redis = "REDIS_PASSWORD_URL=redis://u:p@h"
        red_redis, hit_redis = redact_fortress_secrets(raw_redis)
        self.assertTrue(hit_redis)
        self.assertEqual(red_redis, "REDIS_PASSWORD_URL=redis://u:<REDACTED_SECRET>@h")
        red_redis_2, hit_redis_2 = redact_fortress_secrets(red_redis)
        self.assertFalse(hit_redis_2)
        self.assertEqual(red_redis_2, red_redis)

        red_pgpass, hit_pgpass = redact_fortress_secrets("PGPASSWORD=<REDACTED_SECRET>")
        self.assertFalse(hit_pgpass)
        self.assertEqual(red_pgpass, "PGPASSWORD=<REDACTED_SECRET>")
        raw_pgpass_red, raw_pgpass_hit = redact_fortress_secrets("PGPASSWORD=ProdDbSecret987")
        self.assertTrue(raw_pgpass_hit)
        self.assertEqual(raw_pgpass_red, "PGPASSWORD=<REDACTED_SECRET>")

        # P1-2: URL Telegram Bot API со слитным префиксом bot<digits>:<token> + JSON/dict ключи в кавычках
        tg_url = "https://api.telegram.org/bot123456789:AAH_real_secret_token_value_1234567890/getMe"
        tg_expected = "https://api.telegram.org/bot<REDACTED_SECRET>/getMe"
        tg_red_1, tg_hit_1 = redact_fortress_secrets(tg_url)
        self.assertTrue(tg_hit_1)
        self.assertEqual(tg_red_1, tg_expected)
        tg_red_2, tg_hit_2 = redact_fortress_secrets(tg_expected)
        self.assertFalse(tg_hit_2)
        self.assertEqual(tg_red_2, tg_expected)

        json_pw = '{"password": "SuperSecretProdPassword!"}'
        json_pw_exp = '{"password": "<REDACTED_SECRET>"}'
        jpw_1, jpw_hit_1 = redact_fortress_secrets(json_pw)
        self.assertTrue(jpw_hit_1)
        self.assertEqual(jpw_1, json_pw_exp)
        self.assertEqual(redact_fortress_secrets(json_pw_exp), (json_pw_exp, False))

        py_dict_wh = "{'webhook_secret': '" + "whsec_" + "live_9876543210abcdef'}"
        py_dict_exp = "{'webhook_secret': '<REDACTED_SECRET>'}"
        self.assertEqual(redact_fortress_secrets(py_dict_wh), (py_dict_exp, True))
        self.assertEqual(redact_fortress_secrets(py_dict_exp), (py_dict_exp, False))

        # Служебные enum-строки и голые числа без кавычек не маскируются
        safe_enums = '{"password_authentication": "no", "permit_root_login": "prohibit-password", "max_tokens": 4096}'
        self.assertEqual(redact_fortress_secrets(safe_enums), (safe_enums, False))

        # Сохранение имени ключа исключает подмену FAKE_TOKEN вместо BOT_TOKEN
        sec_proj = self.tmp_dir / "sec_quote_proj"
        sec_proj.mkdir()
        (sec_proj / "config.py").write_text(
            'BOT_TOKEN = "123456789:AAH_real_secret_bot_token_value_12345"\n',
            encoding="utf-8",
        )
        fake_ev = {
            "kind": "code",
            "file": "config.py",
            "start_line": 1,
            "end_line": 1,
            "quote": 'FAKE_TOKEN = "<REDACTED_SECRET>"',
        }
        errs = validate_evidence_entry(fake_ev, sec_proj, "SEC-01", frozenset({"code"}))
        self.assertTrue(any("EVIDENCE_QUOTE_MISMATCH" in e for e in errs), errs)

        matching_ev = {
            "kind": "code",
            "file": "config.py",
            "start_line": 1,
            "end_line": 1,
            "quote": 'BOT_TOKEN = "<REDACTED_SECRET>"',
        }
        self.assertEqual(validate_evidence_entry(matching_ev, sec_proj, "SEC-01", frozenset({"code"})), [])

    # =========================================================================
    # Group 3: inventory_scanner, static_security_scan & P1-3 UNC .git block
    # =========================================================================
    def test_group3_inventory_auth_stitching_unc_git_and_sast_detectors(self) -> None:
        # 1. FastAPI(dependencies=...) + P1-5: 2-уровневая транзитивная цепочка include_router + защита от циклов
        global_auth_proj = self.tmp_dir / "global_auth_proj"
        global_auth_proj.mkdir()
        (global_auth_proj / "main.py").write_text(
            "\n".join(
                [
                    "from fastapi import Depends, FastAPI",
                    "def verify_token(): return True",
                    "app = FastAPI(dependencies=[Depends(verify_token)])",
                    "@app.get('/items//list/')",
                    "async def list_items(): return []",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        inv_global = run_inventory_scan(global_auth_proj, self.tmp_dir / "run_global")
        self.assertEqual(inv_global["http_endpoints"][0]["key"], "GET /items/list")
        self.assertTrue(inv_global["http_endpoints"][0]["has_local_or_router_auth"])
        self.assertEqual(inv_global["http_endpoints_without_local_auth"], [])

        nested_proj = self.tmp_dir / "nested_routers_proj"
        nested_proj.mkdir()
        (nested_proj / "main.py").write_text(
            "\n".join(
                [
                    "from fastapi import APIRouter, Depends, FastAPI",
                    "def auth(): return True",
                    "app = FastAPI()",
                    "v1 = APIRouter()",
                    "orders = APIRouter()",
                    "@orders.get('/list')",
                    "async def list_orders(): return []",
                    "v1.include_router(orders, prefix='/orders')",
                    "app.include_router(v1, prefix='/api/v1', dependencies=[Depends(auth)])",
                    "cyc_a = APIRouter(prefix='/ca')",
                    "cyc_b = APIRouter(prefix='/cb')",
                    "cyc_a.include_router(cyc_b)",
                    "cyc_b.include_router(cyc_a)",
                    "@cyc_a.get('/ping')",
                    "async def cyc_ping(): return {}",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        inv_nested = run_inventory_scan(nested_proj, self.tmp_dir / "run_nested")
        nested_map = {e["key"]: e["has_local_or_router_auth"] for e in inv_nested["http_endpoints"]}
        self.assertIn("GET /api/v1/orders/list", nested_map)
        self.assertTrue(nested_map["GET /api/v1/orders/list"])

        # 2. APIRouter(dependencies=...) + неавторизованные маршруты + P1-3 UNC .git + SAST
        vuln_proj = self.tmp_dir / "vuln_proj"
        (vuln_proj / "web").mkdir(parents=True)
        # Отравленный текстовый файл .git с UNC gitdir обязан блокироваться без запуска git.exe
        (vuln_proj / ".git").write_text("gitdir: //127.0.0.1/share/repo.git\n", encoding="utf-8")
        self.assertIsNone(locate_safe_git_dirs(vuln_proj))

        (vuln_proj / "Dockerfile").write_text(
            'FROM python:latest\nCMD ["uvicorn", "app:app", "--workers", "4"]\n',
            encoding="utf-8",
        )
        (vuln_proj / "app.py").write_text(
            "\n".join(
                [
                    "from fastapi import APIRouter, Depends, FastAPI",
                    "from fastapi.middleware.cors import CORSMiddleware",
                    "",
                    f"STRIPE_SECRET = '{'sk_' + 'live_SuperSecretValue1234567890'}'",
                    "app = FastAPI()",
                    "app.add_middleware(",
                    "    CORSMiddleware,",
                    "    allow_origins=['*'],",
                    "    allow_credentials=True,",
                    ")",
                    "def check_admin(): return True",
                    "def get_db(): return None",
                    "admin_router = APIRouter(prefix='/admin', dependencies=[Depends(check_admin)])",
                    "@admin_router.post('/ban')",
                    "async def ban_user(): return {'ok': True}",
                    "app.include_router(admin_router, prefix='/api')",
                    "",
                    "@app.get('/public/ping')",
                    "async def public_ping(db=Depends(get_db)):",
                    "    db.execute(f'SELECT * FROM users WHERE id = {db}')",
                    "    return {'pong': True}",
                    "",
                    "async def boot_bot(dp, bot):",
                    "    await dp.start_polling(bot)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (vuln_proj / "web" / "miniapp.ts").write_text(
            "const uid = window.Telegram.WebApp.initDataUnsafe.user?.id;\n",
            encoding="utf-8",
        )

        run_vuln = self.tmp_dir / "run_vuln"
        inv_vuln = run_inventory_scan(vuln_proj, run_vuln)
        ep_by_key = {e["key"]: e["has_local_or_router_auth"] for e in inv_vuln["http_endpoints"]}
        self.assertEqual(ep_by_key, {"GET /public/ping": False, "POST /api/admin/ban": True})
        self.assertEqual(inv_vuln["http_endpoints_without_local_auth"], ["GET /public/ping"])

        real_subproc_run = subprocess.run
        git_invocations: list[Any] = []

        def _spy_subprocess_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
            first_arg = str(cmd[0]).lower() if isinstance(cmd, (list, tuple)) and cmd else str(cmd).lower()
            if first_arg in {"git", "git.exe"} or first_arg.endswith(("/git", "\\git", "/git.exe", "\\git.exe")):
                git_invocations.append(cmd)
            return real_subproc_run(cmd, *args, **kwargs)

        with mock.patch("subprocess.run", side_effect=_spy_subprocess_run):
            sast = run_static_security_scan(vuln_proj, run_vuln)
        self.assertEqual(git_invocations, [], f"git.exe не должен вызываться на UNC .git: {git_invocations}")

        self.assertFalse(sast["git_available"])
        self.assertEqual(len(sast["production_secrets_found"]), 1)
        red_snip = sast["production_secrets_found"][0]["snippet_redacted"]
        self.assertIn("<REDACTED_SECRET>", red_snip)
        self.assertNotIn("SuperSecretValue1234567890", red_snip)

        sink_kinds = {s["kind"] for s in sast["dangerous_sinks"]}
        self.assertIn("telegram_initdata_unsafe", sink_kinds)
        self.assertIn("raw_sql_interpolation", sink_kinds)
        self.assertIn("wildcard_cors_with_credentials", sink_kinds)
        self.assertIn("multiworker_bot_polling", sink_kinds)

    # =========================================================================
    # Group 4: evidence_rules, verify-shard & 10-поточный стресс на Windows
    # =========================================================================
    def test_group4_evidence_rules_anti_cheat_and_multithreaded_verify_shard(self) -> None:
        proj = self.tmp_dir / "ev_proj"
        run_dir = self.tmp_dir / "ev_run"
        ev_bundle = _seed_sample_audited_project(proj)
        (proj / "app" / "secrets_cfg.py").write_text(
            f'API_TOKEN = "{"sk_" + "live_RealSecretTokenForQuoteTest12345"}"\n}}\n',
            encoding="utf-8",
        )
        big_lines = [f"line_{i} = {i}" for i in range(1, 85)]
        (proj / "app" / "large.py").write_text("\n".join(big_lines) + "\n", encoding="utf-8")

        inv = run_inventory_scan(proj, run_dir)
        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)
        comp_flags = inv["component_flags"]
        allowed_pass = frozenset({"code", "config"})

        # 1. Сырой секрет отклоняется, замаскированный проходит
        raw_sec_ev = {
            "kind": "code",
            "file": "app/secrets_cfg.py",
            "start_line": 1,
            "end_line": 1,
            "quote": f'API_TOKEN = "{"sk_" + "live_RealSecretTokenForQuoteTest12345"}"',
        }
        self.assertTrue(
            any("UNREDACTED_SECRET_IN_EVIDENCE" in e for e in validate_evidence_entry(raw_sec_ev, proj, "SEC-01", allowed_pass))
        )
        red_sec_ev = {
            "kind": "code",
            "file": "app/secrets_cfg.py",
            "start_line": 1,
            "end_line": 1,
            "quote": 'API_TOKEN = "<REDACTED_SECRET>"',
        }
        self.assertEqual(validate_evidence_entry(red_sec_ev, proj, "SEC-01", allowed_pass), [])

        # 2. Окно 1..9999 и окно > 60 строк -> INVALID_EVIDENCE_LINE_RANGE
        oob_ev = {"kind": "code", "file": "app/large.py", "start_line": 1, "end_line": 9999, "quote": "line_1 = 1\nline_2 = 2"}
        self.assertTrue(
            any("INVALID_EVIDENCE_LINE_RANGE" in e for e in validate_evidence_entry(oob_ev, proj, "ARCH-01", allowed_pass))
        )
        span_ev = {"kind": "code", "file": "app/large.py", "start_line": 1, "end_line": 65, "quote": "line_1 = 1\nline_2 = 2"}
        self.assertTrue(
            any("INVALID_EVIDENCE_LINE_RANGE" in e for e in validate_evidence_entry(span_ev, proj, "ARCH-01", allowed_pass))
        )

        # 3. bool в start_line отклоняется
        bool_ev = {"kind": "code", "file": "app/large.py", "start_line": True, "end_line": 2, "quote": "line_1 = 1\nline_2 = 2"}
        self.assertTrue(
            any("INVALID_LINE_TYPES" in e for e in validate_evidence_entry(bool_ev, proj, "ARCH-01", allowed_pass))
        )

        # 4. Короткие/пустые цитаты "}" и голый "<REDACTED_SECRET>" отклоняются
        brace_ev = {"kind": "code", "file": "app/secrets_cfg.py", "start_line": 2, "end_line": 2, "quote": "}"}
        self.assertTrue(
            any("INSUBSTANTIAL_EVIDENCE_QUOTE" in e for e in validate_evidence_entry(brace_ev, proj, "ARCH-01", allowed_pass))
        )
        bare_red_ev = {
            "kind": "code",
            "file": "app/secrets_cfg.py",
            "start_line": 1,
            "end_line": 1,
            "quote": "<REDACTED_SECRET>",
        }
        self.assertTrue(
            any("INSUBSTANTIAL_EVIDENCE_QUOTE" in e for e in validate_evidence_entry(bare_red_ev, proj, "SEC-01", allowed_pass))
        )

        # 5. Запрет missing_artifact на PASS
        miss_on_pass = {"kind": "missing_artifact", "expected_paths": ["nonexistent.yaml"], "detail": "Файла нет"}
        self.assertTrue(
            any("MISSING_ARTIFACT_FORBIDDEN_ON_PASS" in e for e in validate_evidence_entry(miss_on_pass, proj, "INV-01", allowed_pass))
        )

        # 6. Запрет ленивого NEEDS_VPS на локальном пункте и ленивого NA на активном компоненте
        code_cat_item = next(
            it for it in catalog["items_by_id"].values()
            if it["evidence_kind"] == "code" and it["component_flag"] == "has_http_endpoints"
        )
        lazy_vps = {"id": code_cat_item["id"], "status": "NEEDS_VPS", "evidence": []}
        self.assertTrue(
            any("NEEDS_VPS_FORBIDDEN_ON_LOCAL_ITEM" in e for e in validate_shard_item(lazy_vps, code_cat_item, proj, comp_flags))
        )
        lazy_na = {
            "id": code_cat_item["id"],
            "status": "NA",
            "na_reason_ru": "Якобы нет HTTP маршрутов в сервисе",
            "na_override_evidence": [],
            "evidence": [],
        }
        self.assertTrue(
            any("NA_OVERRIDE_EVIDENCE_REQUIRED" in e for e in validate_shard_item(lazy_na, code_cat_item, proj, comp_flags))
        )

        # 7. 10 параллельных потоков verify-shard + конкурентный os.replace соседних шардов без WinError 5
        _populate_all_ten_shards(run_dir, catalog, ev_bundle)

        def _worker_task(idx: int) -> bool:
            sid = SHARD_IDS[idx % len(SHARD_IDS)]
            shard_file = run_dir / "shard_results" / f"{sid}.json"
            existing = json.loads(shard_file.read_text(encoding="utf-8"))
            for _ in range(3):
                atomic_write_json_stdlib(shard_file, existing)
                res = verify_single_shard(run_dir, sid)
                if not res["ok"]:
                    raise AssertionError(f"Сбой параллельного verify-shard {sid}: {res['errors']}")
            return True

        with ThreadPoolExecutor(max_workers=10) as pool:
            futures = [pool.submit(_worker_task, i) for i in range(10)]
            results = [f.result(timeout=30) for f in futures]
        self.assertEqual(results, [True] * 10)

        # 8. Детекция мутации файла проверяемого проекта во время аудита
        (proj / "app" / "main.py").write_text("# mutated during audit\n", encoding="utf-8")
        drift_res = verify_single_shard(run_dir, "shard_01")
        self.assertFalse(drift_res["ok"])
        self.assertTrue(any("AUDITED_REPO_MUTATED_DURING_AUDIT" in e for e in drift_res["errors"]), drift_res["errors"])

    # =========================================================================
    # Group 5: sandbox_harness, stdlib-only изоляция, Windows IOCP & AsyncLoadProbe
    # =========================================================================
    def test_group5_sandbox_stdlib_only_subprocess_socket_guard_and_load_probe(self) -> None:
        # 1. Подпроцесс с собственным пакетом backend/ импортирует fortress_audit.sandbox_harness без конфликта имён
        ext_proj = self.tmp_dir / "external_app"
        (ext_proj / "backend").mkdir(parents=True)
        (ext_proj / "backend" / "__init__.py").write_text("APP_MARKER = 'EXTERNAL_BACKEND_OK'\n", encoding="utf-8")
        probe_script = "\n".join(
            [
                "import json, sys",
                f"sys.path.append({str(LGRAPH_REPO_ROOT / 'scripts')!r})",
                "from fortress_audit.sandbox_harness import LoopbackOnlySocketGuard, AsyncLoadProbe",
                "lgraph_leaks = [m for m in sys.modules if m == 'scripts' or m.startswith('scripts.') or m == 'backend' or m.startswith('backend.')]",
                "import backend as audited_backend",
                "print(json.dumps({'leaks': lgraph_leaks, 'marker': audited_backend.APP_MARKER}))",
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe_script],
            cwd=str(ext_proj),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        sub_out = json.loads(proc.stdout)
        self.assertEqual(sub_out["leaks"], [])
        self.assertEqual(sub_out["marker"], "EXTERNAL_BACKEND_OK")

        # 2. LoopbackOnlySocketGuard: socketpair + loopback HTTP работают, не-loopback/IOCP/DNS/AF_UNIX блокируются
        unix_dir = self.tmp_dir / "allowed_unix"
        unix_dir.mkdir()

        async def _exercise_guard() -> None:
            loop = asyncio.get_running_loop()
            s1, s2 = socket.socketpair()
            try:
                s1.sendall(b"ping")
                self.assertEqual(s2.recv(4), b"ping")
            finally:
                s1.close()
                s2.close()

            async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                await reader.read(64)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                await writer.drain()
                writer.close()
                await writer.wait_closed()

            srv = await asyncio.start_server(_handle_client, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            try:
                r, w = await asyncio.open_connection("127.0.0.1", port)
                w.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                await w.drain()
                resp = await r.read(128)
                self.assertIn(b"200 OK", resp)
                w.close()
                await w.wait_closed()
            finally:
                srv.close()
                await srv.wait_closed()

            for bad_bind in (("", 0), ("0.0.0.0", 0)):
                bs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    with self.assertRaises(PermissionError):
                        bs.bind(bad_bind)
                finally:
                    bs.close()

            cs = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            cs.setblocking(False)
            try:
                with self.assertRaises(PermissionError):
                    await loop.sock_connect(cs, ("8.8.8.8", 53))
            finally:
                cs.close()

            if socket.has_ipv6:
                v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                try:
                    with self.assertRaises(PermissionError):
                        v6.connect(("::ffff:8.8.8.8", 53))
                finally:
                    v6.close()

            if IocpProactor is not None and hasattr(loop, "_proactor") and isinstance(getattr(loop, "_proactor"), IocpProactor):
                us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    with self.assertRaises(PermissionError):
                        loop._proactor.sendto(us, b"pkt", addr=("8.8.8.8", 53))  # type: ignore[attr-defined]
                finally:
                    us.close()

            with self.assertRaises(PermissionError):
                socket.getaddrinfo("example.com", 443)
            with self.assertRaises(PermissionError):
                socket.getaddrinfo(host="example.com", port=443)
            kw_addr = socket.getaddrinfo(host="127.0.0.1", port=8000)
            self.assertTrue(len(kw_addr) >= 1)

            af_unix = getattr(socket, "AF_UNIX", None)
            if af_unix is not None:
                ux = socket.socket(af_unix, socket.SOCK_STREAM)
                try:
                    with self.assertRaises(PermissionError):
                        ux.connect(str(self.tmp_dir / "outside.sock"))
                    with self.assertRaises(PermissionError):
                        ux.connect("\x00abstract_forbidden")
                    with self.assertRaises(PermissionError):
                        ux.bind(b"\x00abstract_bind_forbidden")
                finally:
                    ux.close()

        with LoopbackOnlySocketGuard(allowed_unix_root=unix_dir):
            asyncio.run(_exercise_guard())

        # 3. AsyncLoadProbe: сохранение was_tracing, расчёт p50/p95/p99 и детекция time.sleep(0.12)
        tracemalloc.start()
        try:
            self.assertTrue(tracemalloc.is_tracing())

            async def _fast_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
                await receive()
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok"})

            fast_metrics = asyncio.run(AsyncLoadProbe(total_requests=20, concurrency=5).run_asgi(_fast_asgi))
            self.assertTrue(tracemalloc.is_tracing(), "AsyncLoadProbe не должен останавливать чужой tracemalloc!")
            self.assertEqual(fast_metrics["http_2xx"], 20)
            self.assertEqual(fast_metrics["http_5xx"], 0)
            self.assertLessEqual(fast_metrics["p50_ms"], fast_metrics["p95_ms"])
            self.assertLessEqual(fast_metrics["p95_ms"], fast_metrics["p99_ms"])
        finally:
            tracemalloc.stop()

        self.assertFalse(tracemalloc.is_tracing())
        slept_once = False

        async def _blocking_step(idx: int) -> int:
            nonlocal slept_once
            if idx == 2 and not slept_once:
                slept_once = True
                time.sleep(0.12)
            await asyncio.sleep(0.002)
            return 200

        lag_metrics = asyncio.run(AsyncLoadProbe(total_requests=8, concurrency=4).run_callable(_blocking_step))
        self.assertFalse(tracemalloc.is_tracing())
        self.assertGreaterEqual(lag_metrics["max_event_loop_lag_ms"], 70.0)

    # =========================================================================
    # Group 6: vps_readonly_audit.sh, vps_ingestor & TAMPERED_VPS_OVERRIDES
    # =========================================================================
    def test_group6_vps_script_hygiene_ingestor_statuses_and_tamper_detection(self) -> None:
        raw_sh = VPS_AUDIT_SH_PATH.read_bytes()
        self.assertEqual(raw_sh.count(b"\r"), 0, "В vps_readonly_audit.sh обнаружены байты CR (\\r)!")
        sh_lines = raw_sh.decode("utf-8").splitlines()
        self.assertLessEqual(len(sh_lines), 255)
        sh_text = raw_sh.decode("utf-8")
        for forbidden_token in ("Config.Env", "Config.Cmd", ".Args"):
            self.assertNotIn(forbidden_token, sh_text)

        # P1-4 + P2-2: функциональная проверка парсеров sshd_config / nginx / Caddyfile через bash (если установлен)
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        bash_bin = str(git_bash) if git_bash.is_file() else None
        if bash_bin is not None:
            fake_etc = self.tmp_dir / "fake_etc"
            (fake_etc / "ssh" / "sshd_config.d").mkdir(parents=True)
            (fake_etc / "ssh" / "sshd_config.d" / "00-hardening.conf").write_text(
                "# Commented PasswordAuthentication yes\nPasswordAuthentication no\nPermitRootLogin no\n",
                encoding="utf-8",
            )
            (fake_etc / "ssh" / "sshd_config").write_text(
                "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\n",
                encoding="utf-8",
            )
            (fake_etc / "nginx" / "sites-enabled").mkdir(parents=True)
            (fake_etc / "nginx" / "nginx.conf").write_text(
                "# listen 443 ssl;\nhttp { include /etc/nginx/sites-enabled/*; }\n",
                encoding="utf-8",
            )
            (fake_etc / "nginx" / "sites-enabled" / "default").write_text(
                "server { listen 80; # ssl_certificate /etc/ssl/x.pem;\n}\n",
                encoding="utf-8",
            )
            (fake_etc / "nginx" / "proxy_params").write_text(
                "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n",
                encoding="utf-8",
            )
            fake_etc_posix = fake_etc.as_posix()
            patched_sh = sh_text.replace("/etc/", f"{fake_etc_posix}/").replace(
                'SSHD_BIN="$(command -v sshd 2>/dev/null || true)"', 'SSHD_BIN=""'
            )
            test_sh = self.tmp_dir / "run_audit_test.sh"
            test_sh.write_bytes(patched_sh.encode("utf-8"))
            p1 = subprocess.run([bash_bin, str(test_sh)], capture_output=True, text=True, encoding="utf-8", timeout=20, check=False)
            self.assertEqual(p1.returncode, 0, p1.stderr)
            snap_1 = json.loads(p1.stdout)
            self.assertEqual(snap_1["sections"]["ssh"]["password_authentication"], "no")
            self.assertEqual(snap_1["sections"]["ssh"]["permit_root_login"], "no")
            self.assertFalse(snap_1["sections"]["nginx_or_proxy"]["https_configured"])
            self.assertFalse(snap_1["sections"]["nginx_or_proxy"]["safe_forwarded_headers"])

            # Caddy с auto_https off без tls -> https_configured=False, затем боевой домен -> True
            for f in (fake_etc / "nginx").rglob("*"):
                if f.is_file():
                    f.unlink()
            for d in sorted((fake_etc / "nginx").rglob("*"), reverse=True):
                if d.is_dir():
                    d.rmdir()
            (fake_etc / "nginx").rmdir()
            (fake_etc / "caddy").mkdir(parents=True)
            (fake_etc / "caddy" / "Caddyfile").write_text(
                "{\n  auto_https off\n}\napp.example.com {\n  reverse_proxy 127.0.0.1:8000\n}\n",
                encoding="utf-8",
            )
            p2 = subprocess.run([bash_bin, str(test_sh)], capture_output=True, text=True, encoding="utf-8", timeout=20, check=False)
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertFalse(json.loads(p2.stdout)["sections"]["nginx_or_proxy"]["https_configured"])

            (fake_etc / "caddy" / "Caddyfile").write_text(
                "# http://commented\napp.example.com {\n  reverse_proxy 127.0.0.1:8000\n}\n",
                encoding="utf-8",
            )
            p3 = subprocess.run([bash_bin, str(test_sh)], capture_output=True, text=True, encoding="utf-8", timeout=20, check=False)
            self.assertEqual(p3.returncode, 0, p3.stderr)
            snap_3 = json.loads(p3.stdout)
            self.assertTrue(snap_3["sections"]["nginx_or_proxy"]["https_configured"])
            self.assertTrue(snap_3["sections"]["nginx_or_proxy"]["safe_forwarded_headers"])

        # ok -> все 16 PASS
        clean_snap = _make_clean_vps_snapshot()
        clean_eval = evaluate_vps_snapshot(clean_snap)["items"]
        self.assertEqual(set(clean_eval.keys()), SUPPORTED_VPS_RULE_IDS)
        self.assertTrue(all(v["status"] == "PASS" for v in clean_eval.values()))

        # tool_missing: firewall (INFRA-03) -> FAIL, tls/openssl (INFRA-05) -> NEEDS_VPS
        tool_miss_snap = _make_clean_vps_snapshot()
        tool_miss_snap["sections"]["firewall"]["collection_status"] = "tool_missing"
        tool_miss_snap["sections"]["tls"]["collection_status"] = "tool_missing"
        tm_eval = evaluate_vps_snapshot(tool_miss_snap)["items"]
        self.assertEqual(tm_eval["INFRA-03"]["status"], "FAIL")
        self.assertEqual(tm_eval["INFRA-05"]["status"], "NEEDS_VPS")

        # permission_denied: сохраняет NEEDS_VPS без отката доказанных локальных PASS (INFRA-10) / FAIL (INFRA-14) + P1-3 JSON escaping
        proj = self.tmp_dir / "vps_proj"
        run_dir = self.tmp_dir / "vps_run"
        ev_bundle = _seed_sample_audited_project(proj)
        run_inventory_scan(proj, run_dir)
        run_static_security_scan(proj, run_dir)
        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)
        _populate_all_ten_shards(run_dir, catalog, ev_bundle, fail_ids={"INFRA-14"})

        # Доказываем локально INFRA-10 (non_root USER в Dockerfile) как PASS в shard_08
        s08_path = run_dir / "shard_results" / "shard_08.json"
        s08 = json.loads(s08_path.read_text(encoding="utf-8"))
        for it in s08["items"]:
            if it["id"] == "INFRA-10":
                it["status"] = "PASS"
                it["evidence"] = [ev_bundle["docker_ev"]]
        atomic_write_json_stdlib(s08_path, s08)

        write_sandbox_results(
            run_dir,
            category_probes={cat: {"probe_id": f"P-{cat}", "status": "executed", "passed": True, "summary": "OK"} for cat in ACTIVE_PROBE_CATEGORIES_SET},
            lead_probes={},
            load_metrics={"total_requests": 50, "concurrency": 10, "rps": 250.0, "p50_ms": 2.0, "p95_ms": 5.0, "p99_ms": 8.0, "http_2xx": 50, "http_4xx": 0, "http_5xx": 0, "unhandled_errors": 0, "max_event_loop_lag_ms": 4.0, "ram_delta_kib": 12.0, "ram_peak_kib": 64.0},
        )
        atomic_write_json_stdlib(
            run_dir / "arbiter_review.json",
            {
                "schema_version": "1.0.0",
                "discarded_hallucinations": [],
                "status_overrides": [],
                "endpoint_auth_classifications": {
                    "GET /health": {"classification": "intentionally_public", "justification": "Liveness", "evidence": [ev_bundle["health_ev"]]},
                    "GET /api/orders": {"classification": "protected_by_middleware_or_guard", "justification": "Guard", "evidence": [ev_bundle["code_ev"]]},
                    "POST /api/orders": {"classification": "protected_by_middleware_or_guard", "justification": "Guard", "evidence": [ev_bundle["post_ev"]]},
                },
                "arbiter_discovered_leads": [],
                "lead_resolutions": {},
            },
        )

        # P1-3: строка со встроенными \" и \n рядом с PASSWORD=mysecret\" не должна вызывать JSONDecodeError
        perm_snap = _make_clean_vps_snapshot()
        perm_snap["sections"]["docker"]["collection_status"] = "permission_denied"
        perm_snap["sections"]["ssh"]["collection_status"] = "permission_denied"
        perm_snap["diagnostic_note"] = 'multiline\narg="PASSWORD=mysecret" end'
        perm_snap["extra_meta"] = {"admin_password": "SuperSecretJsonPassword!"}
        snap_file = self.tmp_dir / "external_vps_snapshot.json"
        snap_file.write_text(json.dumps(perm_snap), encoding="utf-8")
        ingest_vps_snapshot(run_dir, snap_file)

        saved_snap_txt = (run_dir / "vps_snapshot.json").read_text(encoding="utf-8")
        self.assertNotIn("mysecret", saved_snap_txt)
        self.assertNotIn("SuperSecretJsonPassword!", saved_snap_txt)

        merged = verify_full_audit_run(run_dir, require_tribunal=True)
        self.assertTrue(merged["ok"], merged["errors"])
        self.assertEqual(merged["effective_items"]["INFRA-10"]["status"], "PASS")
        self.assertEqual(merged["effective_items"]["INFRA-14"]["status"], "FAIL")
        self.assertEqual(merged["effective_items"]["INFRA-04"]["status"], "NEEDS_VPS")

        # Ручная подделка vps_ingested_overrides.json -> TAMPERED_VPS_OVERRIDES
        ov_path = run_dir / "vps_ingested_overrides.json"
        tampered = json.loads(ov_path.read_text(encoding="utf-8"))
        tampered["items"]["INFRA-04"]["status"] = "PASS"
        atomic_write_json_stdlib(ov_path, tampered)

        tamper_res = verify_full_audit_run(run_dir, require_tribunal=True)
        self.assertFalse(tamper_res["ok"])
        self.assertTrue(any("TAMPERED_VPS_OVERRIDES" in e for e in tamper_res["errors"]), tamper_res["errors"])

    # =========================================================================
    # Group 7: Сквозной цикл /swarm-Трибунала, GATE-02, 3 вердикта, отчёты, плагины
    # =========================================================================
    def test_group7_end_to_end_tribunal_verdicts_markdown_escaping_and_installer(self) -> None:
        proj = self.tmp_dir / "e2e_proj"
        run_dir = self.tmp_dir / "e2e_run"
        ev_bundle = _seed_sample_audited_project(proj)
        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)

        inv = run_inventory_scan(proj, run_dir)
        self.assertEqual(
            inv["http_endpoints_without_local_auth"],
            ["GET /api/orders", "GET /health", "POST /api/orders"],
        )
        run_static_security_scan(proj, run_dir)

        sample_lead = {
            "lead_id": "L-06-01",
            "from_shard": "shard_06",
            "target": "sandbox",
            "checklist_id": "PAY-01",
            "hypothesis_ru": "Проверить идемпотентность создания заказа.",
            "source_file": "app/main.py",
            "source_line": 27,
        }
        _populate_all_ten_shards(
            run_dir,
            catalog,
            ev_bundle,
            fail_ids={"API-06"},
            leads_by_shard={"shard_06": [sample_lead]},
        )
        for sid in SHARD_IDS:
            self.assertTrue(verify_single_shard(run_dir, sid)["ok"])

        base_cat_probes = {
            cat: {"probe_id": f"P-{cat}", "status": "executed", "passed": True, "summary": "Verified OK"}
            for cat in ACTIVE_PROBE_CATEGORIES_SET
        }
        base_load = {
            "total_requests": 100,
            "concurrency": 20,
            "rps": 340.5,
            "p50_ms": 2.1,
            "p95_ms": 6.4,
            "p99_ms": 9.8,
            "http_2xx": 100,
            "http_4xx": 0,
            "http_5xx": 0,
            "unhandled_errors": 0,
            "max_event_loop_lag_ms": 4.5,
            "ram_delta_kib": 32.0,
            "ram_peak_kib": 180.0,
        }

        # Сценарий А: skipped lead без разбора арбитра + не классифицирован POST /api/orders в GATE-02
        write_sandbox_results(
            run_dir,
            category_probes=base_cat_probes,
            lead_probes={"L-06-01": {"probe_id": "P-L06", "status": "skipped", "reproduced": False, "assertion_summary": "skipped"}},
            load_metrics=base_load,
        )
        partial_arbiter = {
            "schema_version": "1.0.0",
            "discarded_hallucinations": [],
            "status_overrides": [],
            "endpoint_auth_classifications": {
                "GET /health": {"classification": "intentionally_public", "justification": "Healthcheck", "evidence": [ev_bundle["health_ev"]]},
                "GET /api/orders": {"classification": "protected_by_middleware_or_guard", "justification": "AuthMiddleware", "evidence": [ev_bundle["code_ev"]]},
            },
            "arbiter_discovered_leads": [],
            "lead_resolutions": {},
        }
        atomic_write_json_stdlib(run_dir / "arbiter_review.json", partial_arbiter)
        res_unres = verify_full_audit_run(run_dir, require_tribunal=True)
        self.assertFalse(res_unres["ok"])
        self.assertTrue(any("UNRESOLVED_SWARM_CROSS_LEAD" in e for e in res_unres["errors"]), res_unres["errors"])
        self.assertTrue(any("POST /api/orders" in e for e in res_unres["errors"]), res_unres["errors"])

        # Сценарий Б: эксплойт воспроизведён на стенде (reproduced=True), но PAY-01 оставлен PASS
        write_sandbox_results(
            run_dir,
            category_probes=base_cat_probes,
            lead_probes={"L-06-01": {"probe_id": "P-L06", "status": "executed", "reproduced": True, "assertion_summary": "Double charge!"}},
            load_metrics=base_load,
        )
        full_ep_cls = {
            **partial_arbiter["endpoint_auth_classifications"],
            "POST /api/orders": {"classification": "protected_by_middleware_or_guard", "justification": "AuthMiddleware", "evidence": [ev_bundle["post_ev"]]},
        }
        atomic_write_json_stdlib(run_dir / "arbiter_review.json", {**partial_arbiter, "endpoint_auth_classifications": full_ep_cls})
        res_repro = verify_full_audit_run(run_dir, require_tribunal=True)
        self.assertFalse(res_repro["ok"])
        self.assertTrue(any("LEAD_EXPLOIT_REPRODUCED_BUT_MARKED_PASS" in e for e in res_repro["errors"]), res_repro["errors"])

        # Сценарий В (Вердикт 1 — RELEASE_BLOCKED): честный Трибунал с активным FAIL API-06
        write_sandbox_results(
            run_dir,
            category_probes=base_cat_probes,
            lead_probes={"L-06-01": {"probe_id": "P-L06", "status": "executed", "reproduced": False, "assertion_summary": "Idempotent OK"}},
            load_metrics=base_load,
        )
        comp_blocked = compile_fortress_reports(run_dir)
        self.assertTrue(comp_blocked["ok"])
        self.assertEqual(comp_blocked["verdict"], VERDICT_RELEASE_BLOCKED)

        passport_blocked = (run_dir / "owner_control_passport.md").read_text(encoding="utf-8")
        registry_blocked = (run_dir / "full_audit_registry.md").read_text(encoding="utf-8")
        self.assertIn("`````text", passport_blocked)
        self.assertIn("`````text", registry_blocked)
        self.assertNotIn("</untrusted_code_doc>", passport_blocked)
        self.assertNotIn("</untrusted_code_doc>", registry_blocked)
        self.assertIn("\\|", passport_blocked)

        # Сценарий Г (Вердикт 2 — REPO_READY_PENDING_VPS): Арбитр снимает ложный FAIL API-06 с цитатой диска
        arbiter_clean = {
            "schema_version": "1.0.0",
            "discarded_hallucinations": [
                {
                    "checklist_id": "API-06",
                    "new_status": "PASS",
                    "reason_ru": "Лимит скорости подключён глобально.",
                    "na_reason_ru": "",
                    "evidence": [ev_bundle["code_ev"]],
                }
            ],
            "status_overrides": [],
            "endpoint_auth_classifications": full_ep_cls,
            "arbiter_discovered_leads": [],
            "lead_resolutions": {},
        }
        atomic_write_json_stdlib(run_dir / "arbiter_review.json", arbiter_clean)
        comp_pending = compile_fortress_reports(run_dir)
        self.assertTrue(comp_pending["ok"], comp_pending)
        self.assertEqual(comp_pending["verdict"], VERDICT_REPO_READY_PENDING_VPS)
        self.assertEqual(comp_pending["counts"]["needs_vps_count"], 16)

        # Сценарий Г2 (P2-3): 0 статических FAIL, но провалена проба sandbox -> паспорт показывает GATE-08 и пробу
        failed_cat_probes = {
            **base_cat_probes,
            "auth_tamper": {"probe_id": "P-auth", "status": "executed", "passed": False, "summary": "Forged JWT accepted"},
        }
        write_sandbox_results(
            run_dir,
            category_probes=failed_cat_probes,
            lead_probes={"L-06-01": {"probe_id": "P-L06", "status": "executed", "reproduced": False, "assertion_summary": "OK"}},
            load_metrics=base_load,
        )
        comp_sbx_fail = compile_fortress_reports(run_dir)
        self.assertTrue(comp_sbx_fail["ok"], comp_sbx_fail)
        self.assertEqual(comp_sbx_fail["verdict"], VERDICT_RELEASE_BLOCKED)
        sbx_passport = (run_dir / "owner_control_passport.md").read_text(encoding="utf-8")
        self.assertNotIn("Блокирующих дефектов кода и конфигурации репозитория не обнаружено", sbx_passport)
        self.assertIn("GATE-08", sbx_passport)
        self.assertIn("auth_tamper", sbx_passport)

        # Восстанавливаем зелёные пробы перед Фазой 4Б
        write_sandbox_results(
            run_dir,
            category_probes=base_cat_probes,
            lead_probes={"L-06-01": {"probe_id": "P-L06", "status": "executed", "reproduced": False, "assertion_summary": "Idempotent OK"}},
            load_metrics=base_load,
        )

        # Сценарий Д (Вердикт 3 — FORTRESS_CERTIFIED): ingest-vps чистого снимка + compile через CLI
        vps_snap_path = run_dir / "vps_snapshot.json"
        vps_snap_path.write_text(json.dumps(_make_clean_vps_snapshot(), indent=2), encoding="utf-8")

        ing_proc = subprocess.run(
            [sys.executable, "-P", str(CLI_SCRIPT_PATH), "ingest-vps", "--run-dir", str(run_dir), "--vps-json", str(vps_snap_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=20,
            check=False,
        )
        self.assertEqual(ing_proc.returncode, 0, ing_proc.stdout + ing_proc.stderr)

        comp_proc = subprocess.run(
            [sys.executable, "-P", str(CLI_SCRIPT_PATH), "compile", "--run-dir", str(run_dir)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=25,
            check=False,
        )
        self.assertEqual(comp_proc.returncode, 0, comp_proc.stdout + comp_proc.stderr)
        comp_cert = json.loads(comp_proc.stdout)
        self.assertTrue(comp_cert["ok"])
        self.assertEqual(comp_cert["verdict"], VERDICT_FORTRESS_CERTIFIED)
        self.assertEqual(comp_cert["counts"]["needs_vps_count"], 0)
        self.assertIn("FORTRESS_CERTIFIED", (run_dir / "owner_control_passport.md").read_text(encoding="utf-8"))

        # Проверка установщика плагинов строго во временной директории
        plugins_tmp_1 = self.tmp_dir / "plugins_compat"
        compat_res = install_plugins_to_user_profile(target_plugins_root=plugins_tmp_1)
        self.assertIsInstance(compat_res, tuple)
        self.assertEqual(len(compat_res), 2)
        self.assertTrue((plugins_tmp_1 / "prod-fortress-auditor").is_dir())

        plugins_tmp_2 = self.tmp_dir / "plugins_all"
        all_res = install_all_plugins_to_user_profile(target_plugins_root=plugins_tmp_2)
        self.assertIsInstance(all_res, dict)
        self.assertEqual(
            set(all_res.keys()),
            {"lgraph-intelligence", "independent-auditor", "prod-fortress-auditor"},
        )
        fortress_skill_md = (
            all_res["prod-fortress-auditor"] / "skills" / "prod-fortress-auditor" / "SKILL.md"
        ).read_text(encoding="utf-8")
        for marker in ("<PATH_TO_LGRAPH>", "<LGRAPH_PYTHON_EXE>", "<USER_PLUGINS_DIR>"):
            self.assertNotIn(marker, fortress_skill_md)
        self.assertIn(LGRAPH_REPO_ROOT.resolve().as_posix(), fortress_skill_md)
        self.assertIn(plugins_tmp_2.resolve().as_posix(), fortress_skill_md)
        self.assertNotIn("\\U", fortress_skill_md)
        installed_sh = (
            all_res["prod-fortress-auditor"] / "skills" / "prod-fortress-auditor" / "references" / "vps_readonly_audit.sh"
        ).read_bytes()
        self.assertEqual(installed_sh.count(b"\r"), 0)

        # P1-1: закоммиченный .env + SEC-01="FAIL" + SEC-02="PASS" успешно компилирует RELEASE_BLOCKED без противоречия
        dotenv_proj = self.tmp_dir / "dotenv_proj"
        dotenv_run = self.tmp_dir / "dotenv_run"
        dotenv_ev = _seed_sample_audited_project(dotenv_proj)
        (dotenv_proj / ".env").write_text("APP_ENV=production\n", encoding="utf-8")
        run_inventory_scan(dotenv_proj, dotenv_run)
        sast_env = run_static_security_scan(dotenv_proj, dotenv_run)
        self.assertEqual(sast_env["committed_dotenv_files"], [".env"])
        _populate_all_ten_shards(dotenv_run, catalog, dotenv_ev, fail_ids={"SEC-01"})
        write_sandbox_results(dotenv_run, category_probes=base_cat_probes, lead_probes={}, load_metrics=base_load)
        atomic_write_json_stdlib(
            dotenv_run / "arbiter_review.json",
            {
                "schema_version": "1.0.0",
                "discarded_hallucinations": [],
                "status_overrides": [],
                "endpoint_auth_classifications": full_ep_cls,
                "arbiter_discovered_leads": [],
                "lead_resolutions": {},
            },
        )
        comp_dotenv = compile_fortress_reports(dotenv_run)
        self.assertTrue(comp_dotenv["ok"], comp_dotenv)
        self.assertEqual(comp_dotenv["verdict"], VERDICT_RELEASE_BLOCKED)

        # А если SEC-01 оставить PASS при закоммиченном .env -> HARD_FACT_SECRET_CONTRADICTION
        _populate_all_ten_shards(dotenv_run, catalog, dotenv_ev, fail_ids=set())
        bad_dotenv_res = verify_full_audit_run(dotenv_run, require_tribunal=True)
        self.assertFalse(bad_dotenv_res["ok"])
        self.assertTrue(any("HARD_FACT_SECRET_CONTRADICTION" in e for e in bad_dotenv_res["errors"]), bad_dotenv_res["errors"])

    # =========================================================================
    # Group 8: Регрессии Cold Code Audit Round 2 (P1-1..P1-4, P2-1..P2-2)
    # =========================================================================
    def test_group8_round2_audit_regressions(self) -> None:
        # 1. P1-1: 3-веточный захват кавычек (#, , ; ) } ] & | пробел) + _PEM_HEADER_RE + срез внутри PEM-блока
        for raw_case, exp_case in (
            ('DB_PASSWORD = "Prod#Pass,2026;Strong!"', 'DB_PASSWORD = "<REDACTED_SECRET>"'),
            ('DB_PASSWORD = "Ab#SecretPass2026!"', 'DB_PASSWORD = "<REDACTED_SECRET>"'),
            ("API_SECRET = 'Ab)Secret]Pass & More | 2026!'", "API_SECRET = '<REDACTED_SECRET>'"),
            ('--password="Ab#Secret;Pass"', '--password="<REDACTED_SECRET>"'),
            ("--token='Tok#1;2,3)'", "--token='<REDACTED_SECRET>'"),
        ):
            r1, h1 = redact_fortress_secrets(raw_case)
            self.assertTrue(h1, f"Секрет не замаскирован: {raw_case}")
            self.assertEqual(r1, exp_case)
            r2, h2 = redact_fortress_secrets(exp_case)
            self.assertFalse(h2, f"Нарушена идемпотентность: {exp_case}")
            self.assertEqual(r2, exp_case)

        self.assertTrue(redact_fortress_secrets("-----BEGIN ENCRYPTED PRIVATE KEY-----")[1])
        self.assertTrue(redact_fortress_secrets("-----BEGIN PGP PRIVATE KEY BLOCK-----")[1])

        pem_proj = self.tmp_dir / "pem_and_lock_proj"
        (pem_proj / "assets").mkdir(parents=True)
        (pem_proj / "certs.py").write_text(
            "\n".join(
                [
                    'KEY_PEM = """',
                    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
                    "MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI9xRawKeyLine1==",
                    "SecondInteriorPemBase64LineWithPrivateMaterial9876543210abcdef==",
                    "-----END ENCRYPTED PRIVATE KEY-----",
                    '"""',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # P1-4: текстовые .lock и .svg не отсеиваются как бинарные, а бинарный .lock с \x00 отсекается
        (pem_proj / "poetry.lock").write_text(
            '[[package]]\nname = "demo"\nurl = "https://user:LockSecretPass99@pypi.example.com/simple"\n',
            encoding="utf-8",
        )
        (pem_proj / "uv.lock").write_text('version = 1\nrequires-python = ">=3.11"\n', encoding="utf-8")
        (pem_proj / "binary.lock").write_bytes(b"BIN\x00LOCKDATA")
        (pem_proj / "assets" / "logo.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16"/></svg>\n',
            encoding="utf-8",
        )

        pem_run = self.tmp_dir / "pem_run"
        run_inventory_scan(pem_proj, pem_run)
        sast_pem = run_static_security_scan(pem_proj, pem_run)
        sec_files = {s["file"] for s in sast_pem["production_secrets_found"]}
        self.assertIn("certs.py", sec_files)
        self.assertIn("poetry.lock", sec_files)

        # Цитата ТОЛЬКО внутренних строк 3..4 PEM-блока (без BEGIN/END) обязана отклоняться как UNREDACTED_SECRET_IN_EVIDENCE
        interior_pem_ev = {
            "kind": "code",
            "file": "certs.py",
            "start_line": 3,
            "end_line": 4,
            "quote": "MIIFDjBABgkqhkiG9w0BBQ0wMzAbBgkqhkiG9w0BBQwwDgQI9xRawKeyLine1==\nSecondInteriorPemBase64LineWithPrivateMaterial9876543210abcdef==",
        }
        pem_errs = validate_evidence_entry(interior_pem_ev, pem_proj, "SEC-01", frozenset({"code"}))
        self.assertTrue(any("UNREDACTED_SECRET_IN_EVIDENCE" in e for e in pem_errs), pem_errs)

        # А замаскированная цитата всего PEM-блока проходит
        clean_pem_ev = {
            "kind": "code",
            "file": "certs.py",
            "start_line": 1,
            "end_line": 6,
            "quote": 'KEY_PEM = """\n<REDACTED_SECRET>\n"""',
        }
        self.assertEqual(validate_evidence_entry(clean_pem_ev, pem_proj, "SEC-01", frozenset({"code"})), [])

        # Цитаты текстовых uv.lock и logo.svg проходят, а binary.lock с \x00 отклоняется
        self.assertEqual(
            validate_evidence_entry(
                {"kind": "config", "file": "uv.lock", "start_line": 1, "end_line": 2, "quote": 'version = 1\nrequires-python = ">=3.11"'},
                pem_proj,
                "SUP-04",
                frozenset({"config"}),
            ),
            [],
        )
        self.assertEqual(
            validate_evidence_entry(
                {"kind": "code", "file": "assets/logo.svg", "start_line": 1, "end_line": 1, "quote": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16"/></svg>'},
                pem_proj,
                "HDR-13",
                frozenset({"code"}),
            ),
            [],
        )
        bin_errs = validate_evidence_entry(
            {"kind": "config", "file": "binary.lock", "start_line": 1, "end_line": 1, "quote": "BINLOCKDATA"},
            pem_proj,
            "SUP-04",
            frozenset({"config"}),
        )
        self.assertTrue(any("EVIDENCE_FILE_ERROR" in e for e in bin_errs), bin_errs)

        # 2. P1-2 + P1-3: worker-проект без HTTP/бота с load_metrics=None ({}) проходит; битые типы load_metrics и dict в арбитре не роняют шлюз
        worker_proj = self.tmp_dir / "worker_only_proj"
        worker_proj.mkdir()
        (worker_proj / "worker.py").write_text(
            "def process_batch_items(batch: list[int]) -> int:\n    return sum(x * 2 for x in batch)\n",
            encoding="utf-8",
        )
        (worker_proj / "pyproject.toml").write_text('[project]\nname = "worker-demo"\nversion = "1.0.0"\n', encoding="utf-8")
        worker_run = self.tmp_dir / "worker_run"
        w_inv = run_inventory_scan(worker_proj, worker_run)
        self.assertFalse(w_inv["component_flags"]["has_http_endpoints"])
        self.assertFalse(w_inv["component_flags"]["has_telegram_bot"])
        run_static_security_scan(worker_proj, worker_run)

        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)
        w_ev = {
            "code_ev": {"kind": "code", "file": "worker.py", "start_line": 1, "end_line": 2, "quote": "def process_batch_items(batch: list[int]) -> int:\n    return sum(x * 2 for x in batch)"},
            "cfg_ev": {"kind": "config", "file": "pyproject.toml", "start_line": 1, "end_line": 3, "quote": '[project]\nname = "worker-demo"\nversion = "1.0.0"'},
        }
        _populate_all_ten_shards(worker_run, catalog, w_ev)
        for sid in SHARD_IDS:
            sf = worker_run / "shard_results" / f"{sid}.json"
            s_data = json.loads(sf.read_text(encoding="utf-8"))
            changed_s = False
            for it in s_data["items"]:
                if catalog["items_by_id"][it["id"]]["required_probe_category"] == "load_and_loop_lag":
                    it["status"] = "NA"
                    it["na_reason_ru"] = "Фоновый пакетный воркер без HTTP/Telegram контура"
                    it["na_override_evidence"] = [w_ev["code_ev"]]
                    changed_s = True
            if changed_s:
                atomic_write_json_stdlib(sf, s_data)
        all_probes_ok = {
            cat: {"probe_id": f"P-{cat}", "status": "executed", "passed": True, "summary": "OK"}
            for cat in ACTIVE_PROBE_CATEGORIES_SET
            if cat != "load_and_loop_lag"
        }
        write_sandbox_results(worker_run, category_probes=all_probes_ok, lead_probes={}, load_metrics=None)
        atomic_write_json_stdlib(
            worker_run / "arbiter_review.json",
            {
                "schema_version": "1.0.0",
                "discarded_hallucinations": [],
                "status_overrides": [],
                "endpoint_auth_classifications": {},
                "arbiter_discovered_leads": [],
                "lead_resolutions": {},
            },
        )
        w_res = verify_full_audit_run(worker_run, require_tribunal=True)
        self.assertTrue(w_res["ok"], w_res["errors"])
        self.assertEqual(w_res["verdict"], VERDICT_REPO_READY_PENDING_VPS)

        # P1-3: dict вместо list в discarded_hallucinations и status_overrides -> явные ошибки
        atomic_write_json_stdlib(
            worker_run / "arbiter_review.json",
            {
                "schema_version": "1.0.0",
                "discarded_hallucinations": {"bad": 1},
                "status_overrides": {"bad": 2},
                "endpoint_auth_classifications": {},
                "arbiter_discovered_leads": [],
                "lead_resolutions": {},
            },
        )
        bad_arb_res = verify_full_audit_run(worker_run, require_tribunal=True)
        self.assertFalse(bad_arb_res["ok"])
        self.assertTrue(any("INVALID_ARBITER_DISCARDS" in e for e in bad_arb_res["errors"]), bad_arb_res["errors"])
        self.assertTrue(any("INVALID_ARBITER_OVERRIDES" in e for e in bad_arb_res["errors"]), bad_arb_res["errors"])

        # P1-2: строки/None в load_metrics не вызывают TypeError, а возвращают структурированные INVALID_LOAD_METRIC
        write_sandbox_results(
            worker_run,
            category_probes=all_probes_ok,
            lead_probes={},
            load_metrics={"total_requests": "bad", "http_5xx": None, "unhandled_errors": "nan", "max_event_loop_lag_ms": "slow"},
        )
        atomic_write_json_stdlib(
            worker_run / "arbiter_review.json",
            {"schema_version": "1.0.0", "discarded_hallucinations": [], "status_overrides": [], "endpoint_auth_classifications": {}, "arbiter_discovered_leads": [], "lead_resolutions": {}},
        )
        bad_lm_res = verify_full_audit_run(worker_run, require_tribunal=True, write_verdict=True)
        self.assertFalse(bad_lm_res["ok"])
        self.assertTrue(any("INVALID_LOAD_METRIC" in e for e in bad_lm_res["errors"]), bad_lm_res["errors"])
        self.assertTrue((worker_run / "gate_verdict.json").is_file())

        # 3. P2-1 + P2-2: UNC/NUL защита в write_sandbox_results, сырой секрет в vps_snapshot.json и ` -> ' в escape_md_cell
        with self.assertRaises(ValueError):
            write_sandbox_results("")
        with self.assertRaises(ValueError):
            write_sandbox_results("bad\x00dir")
        with self.assertRaises(ValueError):
            write_sandbox_results(r"\\127.0.0.1\share\run")

        write_sandbox_results(worker_run, category_probes=all_probes_ok, lead_probes={}, load_metrics=None)
        raw_vps = _make_clean_vps_snapshot()
        raw_vps["leaked_note"] = 'DB_PASSWORD="RawSecretInSnapshot#1"'
        raw_vps_bytes = (json.dumps(raw_vps, indent=2) + "\n").encode("utf-8")
        (worker_run / "vps_snapshot.json").write_bytes(raw_vps_bytes)
        atomic_write_json_stdlib(
            worker_run / "vps_ingested_overrides.json",
            {
                "schema_version": "1.0.0",
                "snapshot_sha256": hashlib.sha256(raw_vps_bytes).hexdigest(),
                "items": evaluate_vps_snapshot(raw_vps)["items"],
            },
        )
        raw_vps_res = verify_full_audit_run(worker_run, require_tribunal=True)
        self.assertFalse(raw_vps_res["ok"])
        self.assertTrue(any("TAMPERED_VPS_OVERRIDES" in e for e in raw_vps_res["errors"]), raw_vps_res["errors"])

        self.assertEqual(escape_md_cell("Title `breakout` | col"), "Title 'breakout' \\| col")


if __name__ == "__main__":
    unittest.main()
