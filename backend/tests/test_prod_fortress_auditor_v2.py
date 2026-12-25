"""
Изолированный набор автотестов `prod-fortress-auditor v2.0.0` (Quota-Lean & Helium-First):
1. Разделение `inventory.json` (компактный) и `repo_manifest.json` (крипто-дайджест + учёт `.gitignore` + Fail-Closed).
2. Точность фильтра секретов (0 ложных срабатываний на Python kwargs/атрибутах/RU-описаниях/шаблонах `.example` и локальном `.env` в `.gitignore`).
3. Детерминированный префлайт Волны 0 (`auto_facts.json`).
4. Сквозная гидратация 4 доменных пакетов (`hydrate-shard`) и Арбитра (`hydrate-arbiter`) через CLI с `python -P`.
5. Контракт `SKILL.md` / `plugin.json` `v2.0.0` и гигиена `G-13`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

from scripts.fortress_audit import (
    ACTIVE_PROBE_CATEGORIES_SET,
    DOMAIN_SHARD_BUNDLES,
    FORTRESS_AUDITOR_VERSION,
    SHARD_IDS,
    VERDICT_FORTRESS_CERTIFIED,
    atomic_write_json_stdlib,
)
from scripts.fortress_audit.catalog_loader import DEFAULT_CATALOG_DIR, load_full_catalog
from scripts.fortress_audit.evidence_gate import verify_full_audit_run
from scripts.fortress_audit.evidence_rules import verify_single_shard
from scripts.fortress_audit.inventory_scanner import run_inventory_scan
from scripts.fortress_audit.models_and_paths import is_excluded_audit_path, is_test_or_fixture_path, redact_fortress_secrets
from scripts.fortress_audit.arbiter_hydrator import hydrate_compact_arbiter
from scripts.fortress_audit.sandbox_harness import write_sandbox_results
from scripts.fortress_audit.shard_hydrator import hydrate_compact_shards
from scripts.fortress_audit.static_security_scan import run_static_security_scan
from scripts.install_antigravity_plugin import install_all_plugins_to_user_profile

LGRAPH_REPO_ROOT = Path(__file__).resolve().parents[2]
CLI_SCRIPT_PATH = LGRAPH_REPO_ROOT / "scripts" / "fortress_audit_cli.py"
PLUGIN_ROOT = LGRAPH_REPO_ROOT / "antigravity-plugin" / "prod-fortress-auditor"


def _make_clean_vps_snapshot_v2() -> dict[str, Any]:
    return {
        "schema_version": "2.0.0",
        "collected_at_utc": "2026-12-24T12:00:00Z",
        "running_as_root": True,
        "sections": {
            "ports": {"collection_status": "ok", "public_ports": [22, 80, 443], "public_sensitive_ports": [], "unexpected_public_ports": []},
            "firewall": {"collection_status": "ok", "active": True, "backend": "ufw"},
            "ssh": {"collection_status": "ok", "permit_root_login": "no", "password_authentication": "no"},
            "tls": {"collection_status": "ok", "certs_found": 2, "min_days_remaining": 75},
            "nginx_or_proxy": {"collection_status": "ok", "https_configured": True, "safe_forwarded_headers": True},
            "docker": {
                "collection_status": "ok", "containers_count": 3, "non_root_all": True,
                "limits_configured_all": True, "docker_sock_mounted": False, "healthcheck_ok": True, "log_rotation_ok": True,
            },
            "backups": {"collection_status": "ok", "scheduled": True, "schedules_found": ["systemd:pg-backup.timer"]},
            "logs": {"collection_status": "ok", "rotation_configured": True},
            "resources": {"collection_status": "ok", "disk_used_pct": 32, "inode_used_pct": 12, "mem_available_mb": 2048},
            "ntp": {"collection_status": "ok", "synchronized": True},
        },
    }


class ProdFortressAuditorV2TestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patcher = mock.patch.dict(os.environ, {"LGRAPH_ALLOWED_ROOTS": ""})
        self._env_patcher.start()
        self.addCleanup(self._env_patcher.stop)

        self._tmp_ctx = tempfile.TemporaryDirectory(prefix="lgraph_fortress_v2_")
        self.tmp_dir = Path(self._tmp_ctx.name).resolve()
        self.addCleanup(self._tmp_ctx.cleanup)

    def _seed_v2_project(self, proj: Path) -> None:
        (proj / "app").mkdir(parents=True, exist_ok=True)
        (proj / "deploy").mkdir(parents=True, exist_ok=True)
        (proj / ".local_runtime" / "pgdata").mkdir(parents=True, exist_ok=True)
        (proj / "ignored_cache").mkdir(parents=True, exist_ok=True)

        (proj / ".gitignore").write_text(".env\n.local_runtime/\nignored_cache/\n", encoding="utf-8")
        (proj / ".local_runtime" / "pgdata" / "heap.bin").write_bytes(b"PGDATA" * 4096)
        (proj / "ignored_cache" / "cached.py").write_text(
            f"SECRET_TOKEN = '{'sk_' + 'live_IgnoredCache12345678901234'}'\n",
            encoding="utf-8",
        )
        (proj / ".env").write_text(
            f"DB_PASSWORD=LiveDeveloperLocalEnvPassword999!\nOPENROUTER_API_KEY={'sk-' + 'localdev1234567890abcdef123456'}\n",
            encoding="utf-8",
        )
        (proj / ".env.prod.example").write_text(
            "POSTGRES_PASSWORD=CHANGE_ME_LOCAL_PG_PASSWORD\nJWT_SECRET_KEY=replace_with_32_byte_prod_secret\n",
            encoding="utf-8",
        )
        (proj / "app" / "main.py").write_text(
            "\n".join(
                [
                    "from fastapi import Depends, FastAPI",
                    "from fastapi.middleware.cors import CORSMiddleware",
                    "",
                    "UI_LABELS = {'OPENROUTER_API_KEY': 'Ключ OpenRouter для генерации ИИ'}",
                    "",
                    "def build_bot(raw_token: str, row: object, pair: object) -> dict:",
                    "    client = dict(token=raw_token, secret_version=row.secret_version, access_token=pair.access_token)",
                    "    return client",
                    "",
                    "app = FastAPI(title='V2Demo', docs_url=None, redoc_url=None)",
                    "app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)",
                    "",
                    "@app.get('/health')",
                    "async def health() -> dict:",
                    "    return {'status': 'ok'}",
                    "",
                    "@app.get('/api/items')",
                    "async def list_items() -> list:",
                    "    # Protected by global ASGI AuthGuard middleware in production",
                    "    return []",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (proj / "tests").mkdir(parents=True, exist_ok=True)
        (proj / "tests" / "test_auth_fixture.py").write_text(
            "def sample_header() -> str:\n    return 'Authorization: Bearer RealBearerTokenForHydrationTest999'\n",
            encoding="utf-8",
        )
        (proj / "requirements.txt").write_text("fastapi==0.115.0\nuvicorn==0.30.6\n", encoding="utf-8")
        (proj / "uv.lock").write_text('version = 1\nrequires-python = ">=3.11"\n', encoding="utf-8")
        (proj / "Dockerfile").write_text(
            "FROM python:3.12.7-slim\nUSER appuser\nHEALTHCHECK CMD python -c 'print(1)'\n",
            encoding="utf-8",
        )
        (proj / "docker-compose.prod.yml").write_text(
            "services:\n  app:\n    build: .\n    mem_limit: 512m\n    logging:\n      options:\n        max-size: '20m'\n",
            encoding="utf-8",
        )
        (proj / "deploy" / "Caddyfile").write_text(
            "app.example.com {\n  header Strict-Transport-Security \"max-age=31536000\"\n  header X-Content-Type-Options \"nosniff\"\n  reverse_proxy app:8000\n}\n",
            encoding="utf-8",
        )

    def test_v2_domain_bundles_and_exclusions(self) -> None:
        self.assertEqual(FORTRESS_AUDITOR_VERSION, "2.1.0")
        self.assertEqual(len(DOMAIN_SHARD_BUNDLES), 4)
        covered: list[str] = [sid for _, sids in DOMAIN_SHARD_BUNDLES for sid in sids]
        self.assertEqual(len(covered), len(SHARD_IDS))
        self.assertEqual(set(covered), set(SHARD_IDS))
        self.assertTrue(is_excluded_audit_path(".local_runtime/pgdata/base/1"))
        self.assertTrue(is_test_or_fixture_path(".env.prod.example"))
        self.assertTrue(is_test_or_fixture_path("deploy/config.yaml.template"))

    def test_v2_secret_filter_precision_and_true_positives(self) -> None:
        safe_samples = (
            "Bot(token=raw_token)",
            "bot = Bot(\n    token=raw_token,\n)",
            "AuthPair(access_token=pair.access_token, secret_version=row.secret_version)",
            "headers: { 'X-Lgraph-Token': daemonToken, Accept: 'application/json' }",
            "headers: { 'X-Lgraph-Token': daemonToken }",
            "return { access_token: accessToken }",
            "secrets:\n  app_cert:",
            "scheme: Bearer\nauthentication_middleware_handler",
            'JWT_SECRET_KEY = "replace_with_32_byte_prod_secret"',
            'OPENROUTER_API_KEY = "CHANGE_ME_LOCAL_OPENROUTER_API_KEY"',
            '"js-tokens": "^4.0.0"',
            '"tiktoken": "has_llm_ai"',
            '"passed": unchecked_count == 0, "token_budget": token_budget, "production_secrets_found": prod_secrets',
            "POSTGRES_PASSWORD=CHANGE_ME_LOCAL_PG_PASSWORD",
            '{"OPENROUTER_API_KEY": "Ключ OpenRouter для генерации"}',
            "def f(token: str, api_key: string) -> None:",
        )
        for sample in safe_samples:
            red, hit = redact_fortress_secrets(sample)
            self.assertFalse(hit, f"Ложное срабатывание секрета на безопасной строке: {sample!r} -> {red!r}")
            self.assertEqual(red, sample)

        real_secrets = (
            "PGPASSWORD=ProdDbSecret987",
            "basicauth {\n    PGPASSWORD=ProdDbSecret987\n}",
            "PGPASSWORD=ProdDbSecret987; pg_dump",
            "environment: {PGPASSWORD: ProdDbSecret987}",
            "password = supersecret123",
            'DSN = "host=10.0.0.1 user=app password=superSecretPassword99 dbname=prod"',
            "VERIFY_TOKEN=meta_webhook_verify_secret_2026",
            'API_TOKENS="tok_live_alpha999,tok_live_beta888"',
            "password: SuperSecretYamlPass2026",
            'BOT_TOKEN = "123456789:AAH_real_secret_bot_token_value_12345"',
            'ADMIN_PASSWORD = "пароль ProdPass2026"',
            'DB_PASSWORD = "мой секрет 12345"',
            'API_KEY = "ключ sk_test_1234"',
            'DB_PASSWORD = "пароль SuperSecretProdPassword99!"',
            "AUTH_TOKEN=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        )
        for sec in real_secrets:
            red, hit = redact_fortress_secrets(sec)
            self.assertTrue(hit, f"Пропущен реальный секрет: {sec!r}")
            self.assertIn("<REDACTED_SECRET>", red)

    def test_v2_slim_inventory_git_manifest_tamper_and_auto_facts(self) -> None:
        proj = self.tmp_dir / "git_v2_proj"
        self._seed_v2_project(proj)
        git_bin = shutil.which("git")
        self.assertIsNotNone(git_bin, "Для теста Git-манифеста ожидается установленный git")

        subprocess.run(["git", "init"], cwd=str(proj), capture_output=True, check=True, timeout=10)
        subprocess.run(["git", "add", "."], cwd=str(proj), capture_output=True, check=True, timeout=10)
        # Добавим неотслеживаемый, но НЕ игнорируемый файл — он обязан контролироваться манифестом!
        (proj / "app" / "untracked_helper.py").write_text("HELPER_VER = 1\n", encoding="utf-8")

        run_dir = proj / ".fortress_audit_runs" / "run_v2_check"
        inv_mem = run_inventory_scan(proj, run_dir)
        self.assertIn("app/main.py", inv_mem["repo_manifest_sha256"])
        self.assertIn("app/untracked_helper.py", inv_mem["repo_manifest_sha256"])
        self.assertNotIn(".env", inv_mem["repo_manifest_sha256"])
        self.assertFalse(any(k.startswith((".local_runtime/", "ignored_cache/")) for k in inv_mem["repo_manifest_sha256"]))

        inv_disk = json.loads((run_dir / "inventory.json").read_text(encoding="utf-8"))
        self.assertNotIn("repo_manifest_sha256", inv_disk, "На диске inventory.json обязан быть лёгким без карты SHA-256")
        self.assertLess((run_dir / "inventory.json").stat().st_size, 16_384)
        self.assertTrue((run_dir / "repo_manifest.json").is_file())

        sast = run_static_security_scan(proj, run_dir)
        self.assertTrue(sast["git_available"])
        self.assertEqual(sast["committed_dotenv_files"], [])
        self.assertEqual(sast["local_gitignored_dotenv_files"], [".env"])
        self.assertEqual(sast["production_secrets_found"], [])

        auto_facts = json.loads((run_dir / "auto_facts.json").read_text(encoding="utf-8"))
        self.assertEqual(len(auto_facts["fastapi_apps"]), 1)
        self.assertTrue(auto_facts["fastapi_apps"][0]["docs_url_explicit"])
        self.assertFalse(auto_facts["fastapi_apps"][0]["openapi_url_explicit"])
        self.assertTrue(auto_facts["dockerfiles"][0]["effective_non_root_user"])
        self.assertTrue(auto_facts["dockerfiles"][0]["has_healthcheck"])
        self.assertTrue(auto_facts["compose_files"][0]["present_features"]["log_rotation_max_size"])
        self.assertTrue(auto_facts["compose_files"][0]["present_features"]["memory_limits"])
        self.assertTrue(auto_facts["reverse_proxy_configs"][0]["directives_present"]["hsts"])
        self.assertFalse(auto_facts["reverse_proxy_configs"][0]["directives_present"]["frame_ancestors"])
        self.assertIn("uv.lock", auto_facts["project_artifacts"]["lockfiles"])

        # Проверка Fail-Closed защиты при подделке или удалении repo_manifest.json
        manifest_path = run_dir / "repo_manifest.json"
        orig_manifest_bytes = manifest_path.read_bytes()
        tampered_m = json.loads(orig_manifest_bytes.decode("utf-8"))
        tampered_m["repo_manifest_sha256"]["app/main.py"] = "0" * 64
        atomic_write_json_stdlib(manifest_path, tampered_m)
        t_res = verify_single_shard(run_dir, "shard_01")
        self.assertFalse(t_res["ok"])
        self.assertTrue(any("REPO_MANIFEST_TAMPERED" in e for e in t_res["errors"]), t_res["errors"])

        manifest_path.unlink()
        m_res = verify_single_shard(run_dir, "shard_01")
        self.assertFalse(m_res["ok"])
        self.assertTrue(any("REPO_MANIFEST_MISSING" in e for e in m_res["errors"]), m_res["errors"])
        manifest_path.write_bytes(orig_manifest_bytes)

        # P1-1: враждебный .git/config с [include] или UNC путём обязан блокировать вызов git.exe (откат на fs_walk)
        (proj / "tests" / "test_fake_app.py").write_text(
            "from fastapi import FastAPI\nfake_test_app = FastAPI(title='TestOnly')\n",
            encoding="utf-8",
        )
        git_cfg_path = proj / ".git" / "config"
        orig_git_cfg = git_cfg_path.read_text(encoding="utf-8")
        git_cfg_path.write_text(orig_git_cfg + "\n[include]\n\tpath = //192.0.2.1/share/evil_config\n", encoding="utf-8")
        run_hostile_cfg = self.tmp_dir / "run_hostile_git_cfg"
        git_calls: list[Any] = []
        real_run = subprocess.run

        def _spy_run(cmd: Any, *a: Any, **kw: Any) -> Any:
            first = str(cmd[0]).lower() if isinstance(cmd, (list, tuple)) and cmd else str(cmd).lower()
            if first in {"git", "git.exe"} or first.endswith(("/git", "\\git", "/git.exe", "\\git.exe")):
                git_calls.append(cmd)
            return real_run(cmd, *a, **kw)

        with mock.patch("subprocess.run", side_effect=_spy_run):
            sast_hostile = run_static_security_scan(proj, run_hostile_cfg)
        self.assertEqual(git_calls, [], f"git.exe не должен вызываться на враждебном .git/config: {git_calls}")
        self.assertFalse(sast_hostile["git_available"], "git.exe не должен вызываться при [include]/UNC в .git/config!")
        hostile_facts = json.loads((run_hostile_cfg / "auto_facts.json").read_text(encoding="utf-8"))
        self.assertEqual(len(hostile_facts["fastapi_apps"]), 1, "P1-3: тестовый FastAPI() из tests/ не должен попадать в auto_facts.json!")
        git_cfg_path.write_text(orig_git_cfg, encoding="utf-8")

        # Round 2 P1-1: config.worktree с UTF-8 BOM, inline [core] [include "sub"] и склейкой UNC через \\\n
        wt_cfg = proj / ".git" / "config.worktree"
        wt_cfg.write_text("\ufeff[core] bare = false [include \"sub\"]\n\tpath = /\\\n/192.0.2.1/share/wt\n", encoding="utf-8")
        git_calls_wt: list[Any] = []
        with mock.patch("subprocess.run", side_effect=lambda c, *a, **kw: (git_calls_wt.append(c) if "git" in str(c[0]).lower() else None) or real_run(c, *a, **kw)):
            sast_wt = run_static_security_scan(proj, self.tmp_dir / "run_hostile_wt")
        self.assertEqual(git_calls_wt, [], f"git.exe не должен вызываться при враждебном config.worktree: {git_calls_wt}")
        self.assertFalse(sast_wt["git_available"])
        wt_cfg.unlink()

        # Round 3 P1-2 + Round 4 P1-1: mixed-slash UNC, partial quoting ("/""/..."), /"\\"..., \x0b/\r и inline [include]
        for idx_snip, hostile_snippet in enumerate(
            (
                "[core]\n\tworktree = \"/\\\\192.0.2.1\\\\share\"\n",
                "[core]\n\tworktree = \"///192.0.2.1/share\"\n",
                "[core]\n\tworktree = \"//192.0.2.1\\\n;share/repo\"\n",
                "[core]\n\tworktree = \"/\"\"/192.0.2.1/share\"\n",
                "[core]\n\tworktree = /\"\\\\\"192.0.2.1/share\n",
                "[a \"b\x0b;\"] [include]\n\tpath = ../ext.cfg\n",
                "[a \"b\r;\"] [include]\n\tpath = ../ext.cfg\n",
                "[a \"b;\"] [include]\n\tpath = ../ext.cfg\n",
                "[includeIf\"gitdir:../ext\"]\n\tpath = ../ext.cfg\n",
                "[core]\n\tworktree = file://192.0.2.1/share\n",
            )
        ):
            git_cfg_path.write_bytes((orig_git_cfg + "\n" + hostile_snippet).encode("utf-8"))
            mixed_calls: list[Any] = []
            with mock.patch("subprocess.run", side_effect=lambda c, *a, **kw: (mixed_calls.append(c) if "git" in str(c[0]).lower() else None) or real_run(c, *a, **kw)):
                sast_mx = run_static_security_scan(proj, self.tmp_dir / f"run_mx_{idx_snip}")
            self.assertEqual(mixed_calls, [], f"git.exe вызван на враждебном конфиге #{idx_snip}: {hostile_snippet!r}")
            self.assertFalse(sast_mx["git_available"])
        git_cfg_path.write_text(orig_git_cfg, encoding="utf-8")

        # Round 4 P2-1: multi-stage Dockerfile — USER в builder-стадии не должен давать effective_non_root_user=True финальной стадии без USER
        (proj / "Dockerfile.multistage_root").write_text(
            "FROM node:20-alpine AS build\nUSER node\nRUN npm ci\nFROM nginx:1.27-alpine\nCOPY --from=build /app /usr/share/nginx/html\n",
            encoding="utf-8",
        )
        (proj / "Dockerfile.multistage_inherited").write_text(
            "FROM python:3.12-slim AS base\nUSER\tappuser\nHEALTHCHECK \\\n  CMD python -c 'print(1)'\nFROM base AS runtime\nCMD [\"python\", \"-m\", \"app\"]\n",
            encoding="utf-8",
        )
        run_ms = self.tmp_dir / "run_multistage_docker"
        run_static_security_scan(proj, run_ms)
        ms_facts = {d["file"]: d for d in json.loads((run_ms / "auto_facts.json").read_text(encoding="utf-8"))["dockerfiles"]}
        self.assertTrue(ms_facts["Dockerfile.multistage_root"]["has_user_directive"])
        self.assertFalse(ms_facts["Dockerfile.multistage_root"]["effective_non_root_user"])
        self.assertTrue(ms_facts["Dockerfile.multistage_inherited"]["effective_non_root_user"])
        self.assertTrue(ms_facts["Dockerfile.multistage_inherited"]["has_healthcheck"])
        (proj / "Dockerfile.multistage_root").unlink()
        (proj / "Dockerfile.multistage_inherited").unlink()

        # А если кто-то принудительно добавил .env в индекс Git (git add -f .env) -> обязан пойматься!
        subprocess.run(["git", "add", "-f", ".env"], cwd=str(proj), capture_output=True, check=True, timeout=10)
        run_forced = self.tmp_dir / "run_forced_dotenv"
        sast_forced = run_static_security_scan(proj, run_forced)
        self.assertEqual(sast_forced["committed_dotenv_files"], [".env"])
        self.assertGreaterEqual(len(sast_forced["production_secrets_found"]), 1)

    def test_v2_end_to_end_4_domain_hydration_arbiter_cli_and_plugin_sync(self) -> None:
        proj = self.tmp_dir / "e2e_v2_proj"
        run_dir = self.tmp_dir / "e2e_v2_run"
        self._seed_v2_project(proj)
        subprocess.run(["git", "init"], cwd=str(proj), capture_output=True, check=True, timeout=10)
        subprocess.run(["git", "add", "."], cwd=str(proj), capture_output=True, check=True, timeout=10)

        run_inventory_scan(proj, run_dir)
        sast = run_static_security_scan(proj, run_dir)
        self.assertEqual(sast["production_secrets_found"], [])

        # Негативные проверки безопасности hydrate-shard
        inside_repo_compact = proj / "illegal_compact.json"
        inside_repo_compact.write_text('{"shard_id": "shard_01", "items": []}\n', encoding="utf-8")
        try:
            with self.assertRaisesRegex(ValueError, "запрещено размещать внутри проверяемого репозитория"):
                hydrate_compact_shards(run_dir, inside_repo_compact)
        finally:
            inside_repo_compact.unlink()

        with self.assertRaises(ValueError):
            hydrate_compact_shards(run_dir, r"\\127.0.0.1\share\evil.json")

        bad_compact = run_dir / "compact_inputs" / "bad_s01.json"
        atomic_write_json_stdlib(
            bad_compact,
            {"shard_id": "shard_01", "items": [{"id": "INV-01", "status": "PASS", "refs": [["app/main.py", 1, 999]]}]},
        )
        bad_res = hydrate_compact_shards(run_dir, bad_compact)
        self.assertFalse(bad_res["ok"])
        self.assertTrue(any("HYDRATE_LINE_OUT_OF_BOUNDS" in e for e in bad_res["hydration_errors"]), bad_res)
        self.assertFalse((run_dir / "shard_results" / "shard_01.json").exists(), "При ошибке гидратации битый шард не должен записываться!")

        # P1-2: валидный диапазон строк, но неполный шард (MISSING_SHARD_ITEMS) также НЕ должен записывать shard_01.json!
        incomplete_compact = run_dir / "compact_inputs" / "incomplete_s01.json"
        atomic_write_json_stdlib(
            incomplete_compact,
            {"shard_id": "shard_01", "items": [{"id": "INV-01", "status": "PASS", "refs": [["app/main.py", 17, 20]]}]},
        )
        inc_res = hydrate_compact_shards(run_dir, incomplete_compact)
        self.assertFalse(inc_res["ok"])
        self.assertFalse((run_dir / "shard_results" / "shard_01.json").exists(), "P1-2: неполный шард не должен записываться на диск!")

        # Round 2 P1-3: попытка процитировать gitignored .env или ignored_cache/cached.py отклоняется как EVIDENCE_FILE_NOT_IN_MANIFEST
        env_ref_compact = run_dir / "compact_inputs" / "env_ref_s01.json"
        atomic_write_json_stdlib(
            env_ref_compact,
            {"shard_id": "shard_01", "items": [{"id": "INV-01", "status": "PASS", "refs": [[".env", 1, 2]]}]},
        )
        env_ref_res = hydrate_compact_shards(run_dir, env_ref_compact)
        self.assertFalse(env_ref_res["ok"])
        self.assertTrue(any("EVIDENCE_FILE_NOT_IN_MANIFEST" in e for e in env_ref_res["hydration_errors"]), env_ref_res)

        # Полная сборка 4 доменных пакетов (10 шардов = 352 пункта) через компактные refs и CLI hydrate-shard
        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)
        compact_total_bytes = 0
        hydrated_total_bytes = 0

        for dom_idx, (_, shard_ids) in enumerate(DOMAIN_SHARD_BUNDLES, start=1):
            shards_payload: dict[str, Any] = {}
            for sid in shard_ids:
                items_compact: list[dict[str, Any]] = []
                for cat_it in catalog["shards"][sid]["items"]:
                    cid = cat_it["id"]
                    ev_k = cat_it["evidence_kind"]
                    if cid == "API-19":
                        items_compact.append({
                            "id": cid,
                            "status": "FAIL",
                            "finding_title_ru": "Ложный FAIL для проверки снятия Арбитром через hydrate-arbiter",
                            "impact_ru": "Проверка компактной гидратации.",
                            "remediation_ru": "Снять в discarded_hallucinations.",
                            "refs": [["app/main.py", 10, 11]],
                        })
                    elif cid == "PUB-03":
                        # Проверка NA с missing_files / refs
                        items_compact.append({
                            "id": cid,
                            "status": "NA",
                            "na_reason_ru": "Внутренний закрытый сервис без публичной SEO-индексации",
                            "missing_files": [["robots.txt"], "Публичный robots.txt намеренно не публикуется"],
                        })
                    elif cid == "SEC-05":
                        # Проверка авто-маскировки Bearer-секрета при гидратации цитаты с диска
                        items_compact.append({"id": cid, "status": "PASS", "refs": [["tests/test_auth_fixture.py", 1, 2]]})
                    elif ev_k in {"vps_only", "vps_or_config"}:
                        items_compact.append({"id": cid, "status": "NEEDS_VPS"})
                    elif ev_k == "config":
                        items_compact.append({"id": cid, "status": "PASS", "refs": [["requirements.txt", 1, 2]]})
                    else:
                        items_compact.append({"id": cid, "status": "PASS", "refs": [["app/main.py", 17, 20]]})

                leads_list = (
                    [{
                        "lead_id": "L-03-01",
                        "target": "arbiter",
                        "checklist_id": "API-06",
                        "hypothesis_ru": "Проверить защиту маршрута /api/items в глобальном middleware.",
                        "source_file": "app/main.py",
                        "source_line": 17,
                    }]
                    if sid == "shard_03"
                    else []
                )
                shards_payload[sid] = {"items": items_compact, "leads": leads_list}

            dom_file = run_dir / "compact_inputs" / f"dom_0{dom_idx}.json"
            atomic_write_json_stdlib(dom_file, {"shards": shards_payload})
            compact_total_bytes += dom_file.stat().st_size

            proc = subprocess.run(
                [sys.executable, "-P", str(CLI_SCRIPT_PATH), "hydrate-shard", "--run-dir", str(run_dir), "--compact-json", str(dom_file)],
                capture_output=True, text=True, encoding="utf-8", timeout=25, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            h_out = json.loads(proc.stdout)
            self.assertTrue(h_out["ok"], h_out)
            for sid in shard_ids:
                hydrated_total_bytes += (run_dir / "shard_results" / f"{sid}.json").stat().st_size

        # Проверяем, что компактный формат реально сэкономил кратно байт относительно полных шардов и замаскировал токен
        self.assertLess(compact_total_bytes * 2, hydrated_total_bytes)
        s04_txt = (run_dir / "shard_results" / "shard_04.json").read_text(encoding="utf-8")
        self.assertNotIn("RealBearerTokenForHydrationTest999", s04_txt)
        self.assertIn("<REDACTED_SECRET>", s04_txt)

        # Волна 2А: sandbox_results.json
        write_sandbox_results(
            run_dir,
            category_probes={cat: {"probe_id": f"P-{cat}", "status": "executed", "passed": True, "summary": "OK"} for cat in ACTIVE_PROBE_CATEGORIES_SET},
            lead_probes={},
            load_metrics={
                "total_requests": 40, "concurrency": 8, "rps": 310.0, "p50_ms": 1.8, "p95_ms": 4.2, "p99_ms": 6.0,
                "http_2xx": 40, "http_4xx": 0, "http_5xx": 0, "unhandled_errors": 0, "max_event_loop_lag_ms": 3.1,
                "ram_delta_kib": 16.0, "ram_peak_kib": 96.0,
            },
        )

        # P1-2: невалидный обзор Арбитра (пропущен маршрут GATE-02) НЕ должен записывать arbiter_review.json на диск!
        bad_arb_compact = run_dir / "compact_inputs" / "arbiter_incomplete.json"
        atomic_write_json_stdlib(
            bad_arb_compact,
            {
                "discarded_hallucinations": [],
                "status_overrides": [],
                "endpoint_auth_classifications": {
                    "GET /health": {"classification": "intentionally_public", "justification": "Probe", "refs": [["app/main.py", 13, 15]]},
                },
                "arbiter_discovered_leads": [],
                "lead_resolutions": {
                    "L-03-01": {"resolution": "disproved_safe", "summary_ru": "OK", "refs": [["app/main.py", 17, 20]]}
                },
            },
        )
        bad_arb_res = hydrate_compact_arbiter(run_dir, bad_arb_compact)
        self.assertFalse(bad_arb_res["ok"])
        self.assertFalse((run_dir / "arbiter_review.json").exists(), "P1-2: невалидный arbiter_review.json не должен записываться!")

        # Волна 2Б: CLI hydrate-arbiter с компактными refs
        arb_compact_file = run_dir / "compact_inputs" / "arbiter_compact.json"
        atomic_write_json_stdlib(
            arb_compact_file,
            {
                "discarded_hallucinations": [
                    {
                        "checklist_id": "API-19",
                        "new_status": "PASS",
                        "reason_ru": "Маршрут закрыт на уровне reverse-proxy в тестовом контуре.",
                        "refs": [["deploy/Caddyfile", 1, 5]],
                    }
                ],
                "status_overrides": [],
                "endpoint_auth_classifications": {
                    "GET /health": {"classification": "intentionally_public", "justification": "Health probe", "refs": [["app/main.py", 13, 15]]},
                    "GET /api/items": {"classification": "protected_by_middleware_or_guard", "justification": "AuthGuard", "refs": [["app/main.py", 17, 20]]},
                },
                "arbiter_discovered_leads": [],
                "lead_resolutions": {
                    "L-03-01": {"resolution": "disproved_safe", "summary_ru": "Подтверждена защита на уровне шлюза.", "refs": [["app/main.py", 17, 20]]}
                },
            },
        )
        arb_proc = subprocess.run(
            [sys.executable, "-P", str(CLI_SCRIPT_PATH), "hydrate-arbiter", "--run-dir", str(run_dir), "--compact-json", str(arb_compact_file)],
            capture_output=True, text=True, encoding="utf-8", timeout=25, check=False,
        )
        self.assertEqual(arb_proc.returncode, 0, arb_proc.stdout + arb_proc.stderr)
        arb_res = json.loads(arb_proc.stdout)
        self.assertTrue(arb_res["ok"], arb_res)

        # Фаза 4Б + Волна 3: ingest-vps + compile -> FORTRESS_CERTIFIED
        vps_file = run_dir / "vps_snapshot.json"
        atomic_write_json_stdlib(vps_file, _make_clean_vps_snapshot_v2())
        subprocess.run(
            [sys.executable, "-P", str(CLI_SCRIPT_PATH), "ingest-vps", "--run-dir", str(run_dir), "--vps-json", str(vps_file)],
            capture_output=True, text=True, encoding="utf-8", timeout=20, check=True,
        )
        comp_proc = subprocess.run(
            [sys.executable, "-P", str(CLI_SCRIPT_PATH), "compile", "--run-dir", str(run_dir)],
            capture_output=True, text=True, encoding="utf-8", timeout=25, check=False,
        )
        self.assertEqual(comp_proc.returncode, 0, comp_proc.stdout + comp_proc.stderr)
        comp_out = json.loads(comp_proc.stdout)
        self.assertEqual(comp_out["verdict"], VERDICT_FORTRESS_CERTIFIED)
        verdict_check = verify_full_audit_run(run_dir, require_tribunal=True)
        self.assertTrue(verdict_check["ok"])

        # Round 3 P1-1: прямая подмена ссылки в arbiter_review.json на диске на .gitignore-файл (.env) обязана блокироваться!
        arb_disk_path = run_dir / "arbiter_review.json"
        orig_arb_bytes = arb_disk_path.read_bytes()
        forged_arb = json.loads(orig_arb_bytes.decode("utf-8"))
        forged_arb["discarded_hallucinations"][0]["evidence"] = [
            {"kind": "config", "file": "ignored_cache/cached.py", "start_line": 1, "end_line": 1, "quote": "SECRET_TOKEN = '<REDACTED_SECRET>'"}
        ]
        atomic_write_json_stdlib(arb_disk_path, forged_arb)
        forged_res = verify_full_audit_run(run_dir, require_tribunal=True)
        self.assertFalse(forged_res["ok"])
        self.assertTrue(any("EVIDENCE_FILE_NOT_IN_MANIFEST" in e for e in forged_res["errors"]), forged_res["errors"])
        arb_disk_path.write_bytes(orig_arb_bytes)

        # Проверка контракта SKILL.md и plugin.json v2.1.0 при установке во временный профиль
        plugin_meta = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(plugin_meta["version"], "2.1.0")

        tmp_plugins_dir = self.tmp_dir / "installed_plugins_v2"
        installed = install_all_plugins_to_user_profile(target_plugins_root=tmp_plugins_dir)
        installed_skill = (installed["prod-fortress-auditor"] / "skills" / "prod-fortress-auditor" / "SKILL.md").read_text(encoding="utf-8")
        for required_token in (
            "v2.1.0", "gemini-helium-medium", "gemini-helium-high", "gemini-4-neon-high",
            "hydrate-shard", "hydrate-arbiter", "auto_facts.json", "quality_signals",
        ):
            self.assertIn(required_token, installed_skill)
        for forbidden_marker in ("<PATH_TO_LGRAPH>", "<LGRAPH_PYTHON_EXE>", "<USER_PLUGINS_DIR>"):
            self.assertNotIn(forbidden_marker, installed_skill)

    def test_v21_ultimate_precision_detectors_anti_rubber_stamp_asgi_and_vps(self) -> None:
        import asyncio
        from scripts.fortress_audit import VERDICT_REPO_READY_PENDING_VPS
        from scripts.fortress_audit.evidence_rules import validate_shard_item
        from scripts.fortress_audit.sandbox_harness import AsyncLoadProbe, LoopbackOnlySocketGuard
        from scripts.fortress_audit.vps_ingestor import ingest_vps_snapshot

        # 1. Живой контроль чистоты component_flags и orm_or_drivers на самом репозитории Lgraph
        lg_run = self.tmp_dir / "lgraph_live_v21_check"
        lg_inv = run_inventory_scan(LGRAPH_REPO_ROOT, lg_run)
        lg_flags = lg_inv["component_flags"]
        self.assertTrue(lg_flags["has_http_endpoints"])
        self.assertTrue(lg_flags["has_frontend"])
        for false_flag in (
            "has_telegram_bot", "has_miniapp", "has_payments", "has_llm_ai", "has_docker",
            "has_graphql", "has_grpc", "has_multitenancy", "has_email_smtp", "has_file_uploads", "has_websockets",
        ):
            self.assertFalse(lg_flags[false_flag], f"Ложное срабатывание флага {false_flag} на репозитории Lgraph: {lg_inv['component_evidence'][false_flag]}")
        self.assertEqual(lg_inv["db_and_migrations"]["orm_or_drivers"], ["sqlite3"])

        # 2. Синтетический проект v2.1: шум в README.md/JSON, сервисный Depends(get_order_service) vs Annotated[dict, Depends(require_user)],
        #    Next.js (marketing) route group + [...slug], @app.websocket, Aiogram router.message.register, code_risk_facts и SAST AST
        proj = self.tmp_dir / "ult_v21_proj"
        (proj / "app").mkdir(parents=True)
        (proj / "src" / "app" / "(marketing)" / "api" / "items" / "[...slug]").mkdir(parents=True)
        (proj / "web").mkdir(parents=True)
        (proj / "docs").mkdir(parents=True)

        (proj / "README.md").write_text(
            "# Roadmap\nПланируем aiogram, Telegram.WebApp, stripe, GraphQL, grpc, aiosmtplib, UploadFile, WebSocket и redis.\n",
            encoding="utf-8",
        )
        (proj / "docs" / "catalog_sample.json").write_text(
            '{"notes": "aiogram stripe initData GraphQLSchema grpc sqlalchemy prisma redis"}\n',
            encoding="utf-8",
        )
        (proj / "pyproject.toml").write_text(
            "\n".join(
                [
                    "[project]",
                    'name = "sample-v21"',
                    'version = "0.1.0"',
                    'description = "Local service without stripe, graphql, grpc, openai or redis"',
                    'keywords = ["telegram", "stripe", "redis"]',
                    'dependencies = ["psycopg2-binary==2.9.9"]',
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (proj / "web" / "index.html").write_text(
            '<html><body><table class="table-stripe"><p>express delivery</p></table>'
            '<!-- <script src="https://telegram.org/js/telegram-web-app.js"></script> --></body></html>\n',
            encoding="utf-8",
        )
        (proj / "web" / "Card.tsx").write_text(
            'export function Card() { return <div className="bg-stripe"><p>express shipping</p></div>; }\n',
            encoding="utf-8",
        )
        (proj / "web" / "legacy.ts").write_text(
            "// app.get('/commented_legacy', handler)\n/* router.post('/commented_block', handler) */\nexport const X = 1;\n",
            encoding="utf-8",
        )
        (proj / "app" / "deps.py").write_text(
            "\n".join(
                [
                    "from typing import Annotated",
                    "from fastapi import Depends, HTTPException",
                    "",
                    "def get_uow() -> object:",
                    "    return object()",
                    "",
                    "def get_order_service(uow: object = Depends(get_uow)) -> object:",
                    "    return uow",
                    "",
                    "def ensure_member_guard() -> dict:",
                    "    if False:",
                    "        raise HTTPException(status_code=403, detail='Forbidden')",
                    "    return {'uid': 1}",
                    "",
                    "CurrentMember = Annotated[dict, Depends(ensure_member_guard)]",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (proj / "app" / "models.py").write_text(
            "\n".join(
                [
                    "from sqlalchemy import Column, Float, Integer",
                    "from sqlalchemy.orm import mapped_column",
                    "",
                    "def helper_types(chat_id: int, amount: float) -> int:",
                    "    return chat_id",
                    "",
                    "class UserWallet:",
                    "    telegram_id = Column(Integer, primary_key=True)",
                    "    balance = mapped_column(Float, nullable=False)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (proj / "app" / "main.py").write_text(
            "\n".join(
                [
                    "import asyncio, random, requests, time",
                    "import httpx",
                    "from fastapi import Depends, FastAPI, WebSocket",
                    "from fastapi.security import HTTPBearer",
                    "from app.deps import CurrentMember, get_order_service",
                    "",
                    "app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)",
                    "",
                    "async def safe_async_calls(client: httpx.AsyncClient, old_signature: str, new_signature: str, token_type: str) -> bool:",
                    "    def _sync_worker() -> None:",
                    "        time.sleep(0.01)",
                    "    await asyncio.to_thread(_sync_worker)",
                    "    await client.get('https://api.example.com/v1')",
                    "    return (old_signature != new_signature) and (token_type == 'bearer')",
                    "",
                    "@app.post('/orders')",
                    "async def create_order(svc: object = Depends(get_order_service), hdr_sig: str = '') -> dict:",
                    "    time.sleep(0.05)",
                    "    requests.post('https://pay.example.com/charge')",
                    "    httpx.AsyncClient(timeout=None)",
                    "    webhook_secret = get_runtime_secret()",
                    "    if hdr_sig == webhook_secret:",
                    "        otp_code = random.randint(100000, 999999)",
                    "        return {'otp': otp_code}",
                    "    return {'ok': False}",
                    "",
                    "def get_runtime_secret() -> str:",
                    "    return os_env_lookup()",
                    "",
                    "def os_env_lookup() -> str:",
                    "    return 'x'",
                    "",
                    "@app.get('/me')",
                    "async def read_me(member: CurrentMember) -> dict:",
                    "    return member",
                    "",
                    "@app.get('/bearer-inline', dependencies=[Depends(HTTPBearer())])",
                    "async def read_bearer_inline() -> dict:",
                    "    return {'ok': True}",
                    "",
                    "@app.websocket('/ws/events')",
                    "async def ws_events(ws: WebSocket) -> None:",
                    "    await ws.accept()",
                    "",
                    "def setup_bot_handlers(router: object, fn: object) -> None:",
                    "    router.message.register(fn)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (proj / "src" / "app" / "(marketing)" / "api" / "items" / "[...slug]" / "route.ts").write_text(
            "\n".join(
                [
                    "/* Multi-line header comment",
                    " * GraphQL & stripe & @nestjs/common mentioned only in comment",
                    " */",
                    'const ACCEPT = "image/*"; const UPSTREAM = "https://api.example.com/v1";',
                    "export async function POST(req: Request) {",
                    "  return new Response(ACCEPT + UPSTREAM);",
                    "}",
                    "/* Trailing comment after image/* string literal must not eat POST handler */",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        (proj / "docker-compose.yml").write_text(
            "\n".join(
                [
                    "services:",
                    "  app:",
                    "    image: app:1.0.0",
                    "    user: '1000:1000'",
                    "    ports:",
                    "      - '127.0.0.1:8000:8000'",
                    "  db:",
                    "    image: postgres:16.4-alpine",
                    "    ports:",
                    "      - '5432:5432'",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        run_v21 = self.tmp_dir / "run_ult_v21"
        inv_21 = run_inventory_scan(proj, run_v21)
        sast_21 = run_static_security_scan(proj, run_v21)
        facts_21 = json.loads((run_v21 / "auto_facts.json").read_text(encoding="utf-8"))

        # README.md, catalog_sample.json, pyproject.toml description и CSS class="table-stripe" НЕ активировали чужие флаги
        for clean_false in ("has_payments", "has_graphql", "has_grpc", "has_email_smtp", "has_miniapp", "has_multitenancy", "has_llm_ai"):
            self.assertFalse(inv_21["component_flags"][clean_false], f"Шум из README/JSON/TOML/CSS активировал {clean_false}: {inv_21['component_evidence'][clean_false]}")
        self.assertEqual(inv_21["db_and_migrations"]["orm_or_drivers"], ["psycopg", "sqlalchemy"])
        self.assertTrue(inv_21["component_flags"]["has_websockets"])
        self.assertTrue(inv_21["component_flags"]["has_telegram_bot"])
        self.assertTrue(inv_21["component_flags"]["has_docker"])
        self.assertEqual(len(inv_21["websocket_endpoints"]), 1)
        self.assertEqual(inv_21["websocket_endpoints"][0]["key"], "WS /ws/events")
        self.assertEqual(len(inv_21["telegram_handlers"]), 1)

        ep_auth_map = {e["key"]: e["has_local_or_router_auth"] for e in inv_21["http_endpoints"]}
        self.assertEqual(
            ep_auth_map,
            {
                "GET /bearer-inline": True,
                "GET /me": True,
                "POST /api/items/{slug}": False,
                "POST /orders": False,
            },
        )
        next_ep = next(e for e in inv_21["http_endpoints"] if e["key"] == "POST /api/items/{slug}")
        self.assertEqual(next_ep["line"], 5)
        self.assertEqual(inv_21["http_endpoints_without_local_auth"], ["POST /api/items/{slug}", "POST /orders"])

        # Проверка scoped JS-пакетов (@twa-dev/sdk, @sendgrid/mail, @tonconnect/ui) и дефисных пакетов requirements.txt
        scoped_proj = self.tmp_dir / "scoped_pkg_proj"
        scoped_proj.mkdir()
        (scoped_proj / "requirements.txt").write_text(
            "python-telegram-bot==21.6\nlangchain-core==0.3.0\nfastapi-mail==1.4.1\ngoogle-genai==1.0.0\n",
            encoding="utf-8",
        )
        (scoped_proj / "client.ts").write_text(
            'import WebApp from "@twa-dev/sdk";\nimport { MailService } from "@sendgrid/mail";\nconst ton = () => import("@tonconnect/ui");\n',
            encoding="utf-8",
        )
        inv_scoped = run_inventory_scan(scoped_proj, self.tmp_dir / "run_scoped_pkg")
        for req_true in ("has_miniapp", "has_email_smtp", "has_payments", "has_telegram_bot", "has_llm_ai"):
            self.assertTrue(inv_scoped["component_flags"][req_true], f"Не распознан пакет для {req_true}")

        # Проверка точности code_risk_facts и SAST AST (без ложных срабатываний на safe_async_calls, user: '1000:1000' и chat_id: int)
        crf = facts_21["code_risk_facts"]
        blocking_calls = [x["call"] for x in crf["async_blocking_calls"]]
        self.assertEqual(blocking_calls, ["time.sleep", "requests.post"])
        no_to_calls = [x["call"] for x in crf["outbound_http_without_timeout"]]
        self.assertEqual(no_to_calls, ["requests.post", "httpx.AsyncClient(timeout=None)"])
        db_kinds = {(x["kind"], x["column"]) for x in crf["db_schema_risks"]}
        self.assertEqual(db_kinds, {("telegram_id_32bit_int", "telegram_id"), ("float_money_column", "balance")})
        self.assertTrue(facts_21["compose_files"][0]["present_features"]["exposed_ports_without_loopback"])
        exp_refs = facts_21["compose_files"][0]["refs"]["exposed_ports_without_loopback"]
        self.assertEqual(len(exp_refs), 1, f"user: '1000:1000' или 127.0.0.1:8000 не должны попадать в exposed_ports: {exp_refs}")

        sast_kinds = [s["kind"] for s in sast_21["dangerous_sinks"]]
        self.assertEqual(sast_kinds.count("timing_unsafe_secret_compare"), 1, sast_21["dangerous_sinks"])
        self.assertEqual(sast_kinds.count("insecure_random_for_secret"), 1, sast_21["dangerous_sinks"])

        # 3. Запрет DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS во всех 3 контурах + quality_signals + контейнеры=0 на VPS
        catalog = load_full_catalog(DEFAULT_CATALOG_DIR)
        doc_ev = {"kind": "config", "file": "README.md", "start_line": 1, "end_line": 2, "quote": "# Roadmap\nПланируем aiogram, Telegram.WebApp, stripe, GraphQL, grpc, aiosmtplib, UploadFile, WebSocket и redis."}
        doc_errs = validate_shard_item(
            {"id": "AUTH-01", "status": "PASS", "evidence": [doc_ev]},
            catalog["items_by_id"]["AUTH-01"],
            proj,
            inv_21["component_flags"],
        )
        self.assertTrue(any("DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS" in e for e in doc_errs), doc_errs)

        for dom_idx, (_, sids) in enumerate(DOMAIN_SHARD_BUNDLES, start=1):
            sp: dict[str, Any] = {}
            for sid in sids:
                its = []
                for cit in catalog["shards"][sid]["items"]:
                    if cit["evidence_kind"] in {"vps_only", "vps_or_config"}:
                        its.append({"id": cit["id"], "status": "NEEDS_VPS"})
                    else:
                        its.append({"id": cit["id"], "status": "PASS", "refs": [["app/deps.py", 1, 5]]})
                lds = (
                    [{"lead_id": "L-03-01", "target": "arbiter", "checklist_id": "API-06", "hypothesis_ru": "Проверить лимит", "source_file": "app/main.py", "source_line": 15}]
                    if sid == "shard_03"
                    else []
                )
                sp[sid] = {"items": its, "leads": lds}
            df = run_v21 / "compact_inputs" / f"dom_0{dom_idx}.json"
            atomic_write_json_stdlib(df, {"shards": sp})
            self.assertTrue(hydrate_compact_shards(run_v21, df)["ok"])

        write_sandbox_results(
            run_v21,
            category_probes={cat: {"probe_id": f"P-{cat}", "status": "executed", "passed": True, "summary": "OK"} for cat in ACTIVE_PROBE_CATEGORIES_SET},
            lead_probes={},
            load_metrics={"total_requests": 20, "concurrency": 4, "rps": 200.0, "p50_ms": 1.0, "p95_ms": 2.0, "p99_ms": 3.0, "http_2xx": 20, "http_4xx": 0, "http_5xx": 0, "unhandled_errors": 0, "max_event_loop_lag_ms": 2.0, "ram_delta_kib": 8.0, "ram_peak_kib": 32.0},
        )

        # Предпроверка Волны 2Б (до Арбитра): quality_signals фиксируют reused_pass_citations и unaddressed_wave0_risks
        pre_verify = verify_full_audit_run(run_v21, require_tribunal=False)
        self.assertTrue(pre_verify["ok"])
        qs = pre_verify["quality_signals"]
        self.assertGreaterEqual(len(qs["reused_pass_citations"]), 1)
        unaddr_kinds = {u["kind"] for u in qs["unaddressed_wave0_risks"]}
        self.assertTrue(
            {"timing_unsafe_secret_compare", "insecure_random_for_secret", "async_blocking_calls", "outbound_http_without_timeout", "telegram_id_32bit_int", "float_money_column", "exposed_ports_without_loopback"} <= unaddr_kinds,
            unaddr_kinds,
        )
        float_risk = next(u for u in qs["unaddressed_wave0_risks"] if u["kind"] == "float_money_column")
        self.assertIn("PAY-11", float_risk["target_checklist_ids"])

        # GATE-02 и disproved_safe отклоняют голую ссылку на README.md
        doc_arb_file = run_v21 / "compact_inputs" / "arb_doc_only.json"
        atomic_write_json_stdlib(
            doc_arb_file,
            {
                "discarded_hallucinations": [],
                "status_overrides": [],
                "endpoint_auth_classifications": {
                    "POST /orders": {"classification": "protected_by_middleware_or_guard", "justification": "Doc claim", "refs": [["README.md", 1, 2]]},
                    "POST /api/items/{slug}": {"classification": "intentionally_public", "justification": "Public webhook", "refs": [["README.md", 1, 2]]},
                },
                "arbiter_discovered_leads": [],
                "lead_resolutions": {"L-03-01": {"resolution": "disproved_safe", "summary_ru": "Doc claim", "refs": [["README.md", 1, 2]]}},
            },
        )
        doc_arb_res = hydrate_compact_arbiter(run_v21, doc_arb_file)
        self.assertFalse(doc_arb_res["ok"])
        doc_arb_errs = doc_arb_res["verify"]["errors"]
        self.assertEqual(sum("DOC_ONLY_EVIDENCE_FORBIDDEN_ON_CODE_PASS" in e for e in doc_arb_errs), 2, doc_arb_errs)

        # Валидный обзор Арбитра с реальным кодом + снимок VPS с containers_count=0 при has_docker=True -> REPO_READY_PENDING_VPS (5 правил остаются NEEDS_VPS!)
        valid_arb_file = run_v21 / "compact_inputs" / "arb_valid_v21.json"
        atomic_write_json_stdlib(
            valid_arb_file,
            {
                "discarded_hallucinations": [],
                "status_overrides": [],
                "endpoint_auth_classifications": {
                    "POST /orders": {"classification": "protected_by_middleware_or_guard", "justification": "Guard", "refs": [["app/deps.py", 10, 13]]},
                    "POST /api/items/{slug}": {"classification": "intentionally_public", "justification": "Public API", "refs": [["src/app/(marketing)/api/items/[...slug]/route.ts", 5, 7]]},
                },
                "arbiter_discovered_leads": [],
                "lead_resolutions": {"L-03-01": {"resolution": "disproved_safe", "summary_ru": "Checked in code", "refs": [["app/deps.py", 10, 13]]}},
            },
        )
        self.assertTrue(hydrate_compact_arbiter(run_v21, valid_arb_file)["ok"])

        zero_cnt_vps = _make_clean_vps_snapshot_v2()
        zero_cnt_vps["sections"]["docker"]["containers_count"] = 0
        vps_zero_path = run_v21 / "vps_snapshot.json"
        atomic_write_json_stdlib(vps_zero_path, zero_cnt_vps)
        ov_zero = ingest_vps_snapshot(run_v21, vps_zero_path)
        for d_id in ("INFRA-10", "INFRA-13", "INFRA-14", "INFRA-15", "INFRA-16"):
            self.assertEqual(ov_zero["items"][d_id]["status"], "NEEDS_VPS")
        post_vps = verify_full_audit_run(run_v21, require_tribunal=True)
        self.assertTrue(post_vps["ok"], post_vps["errors"])
        self.assertEqual(post_vps["verdict"], VERDICT_REPO_READY_PENDING_VPS)
        self.assertEqual(post_vps["counts"]["needs_vps_count"], 5)

        # 4. AsyncLoadProbe.run_asgi совместимость со Starlette BaseHTTPMiddleware (фоновый await receive() во время обработки) + ::ffff:127.0.0.2
        premature_disconnects = 0

        async def _middleware_style_asgi(scope: dict[str, Any], receive: Any, send: Any) -> None:
            nonlocal premature_disconnects
            req = await receive()
            self.assertEqual(req["type"], "http.request")
            handler_done = False

            async def _watch_disconnect() -> None:
                nonlocal premature_disconnects
                msg = await receive()
                if msg.get("type") == "http.disconnect" and not handler_done:
                    premature_disconnects += 1

            watcher = asyncio.create_task(_watch_disconnect())
            await asyncio.sleep(0.005)
            handler_done = True
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})
            await watcher

        with LoopbackOnlySocketGuard():
            self.assertTrue(len(
                __import__("socket").getaddrinfo(host="::ffff:127.0.0.2", port=8000)
            ) >= 1)
        mw_metrics = asyncio.run(AsyncLoadProbe(total_requests=12, concurrency=4).run_asgi(_middleware_style_asgi))
        self.assertEqual(premature_disconnects, 0, "AsyncLoadProbe.run_asgi преждевременно прислал http.disconnect до конца ответа!")
        self.assertEqual(mw_metrics["http_2xx"], 12)

        # 5. vps_readonly_audit.sh: уязвимый Nginx proxy_set_header x-forwarded-for $http_x_forwarded_for обязан давать safe_forwarded_headers=False
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            sh_src = (PLUGIN_ROOT / "skills" / "prod-fortress-auditor" / "references" / "vps_readonly_audit.sh").read_text(encoding="utf-8")
            fake_etc = self.tmp_dir / "fake_etc_v21"
            (fake_etc / "nginx" / "conf.d").mkdir(parents=True)
            (fake_etc / "nginx" / "nginx.conf").write_text(
                'http { include ' + fake_etc.as_posix() + '/nginx/proxy_params; include ' + fake_etc.as_posix() + '/nginx/conf.d/*.conf; }\n',
                encoding="utf-8",
            )
            (fake_etc / "nginx" / "proxy_params").write_text('proxy_set_header X-Real-IP "$remote_addr";\n', encoding="utf-8")
            (fake_etc / "nginx" / "conf.d" / "spoof.conf").write_text(
                "server { listen 443 ssl; location / { proxy_set_header x-forwarded-for $http_x_forwarded_for; } }\n",
                encoding="utf-8",
            )
            test_sh = self.tmp_dir / "test_vps_v21.sh"
            test_sh.write_bytes(sh_src.replace("/etc/", f"{fake_etc.as_posix()}/").encode("utf-8"))
            p_spoof = subprocess.run([str(git_bash), str(test_sh)], capture_output=True, text=True, encoding="utf-8", timeout=20, check=False)
            self.assertEqual(p_spoof.returncode, 0, p_spoof.stderr)
            self.assertFalse(json.loads(p_spoof.stdout)["sections"]["nginx_or_proxy"]["safe_forwarded_headers"])

            (fake_etc / "nginx" / "conf.d" / "spoof.conf").write_text(
                'server { listen 443 ssl; location / { proxy_set_header X-Forwarded-For "$proxy_add_x_forwarded_for"; } }\n',
                encoding="utf-8",
            )
            p_safe = subprocess.run([str(git_bash), str(test_sh)], capture_output=True, text=True, encoding="utf-8", timeout=20, check=False)
            self.assertEqual(p_safe.returncode, 0, p_safe.stderr)
            self.assertTrue(json.loads(p_safe.stdout)["sections"]["nginx_or_proxy"]["safe_forwarded_headers"])


if __name__ == "__main__":
    unittest.main()
