"""
Регрессионный и интеграционный набор `Lgraph v2.4.3` + `independent-auditor v2.1.0`.

Все тесты выполняются строго в `tempfile.TemporaryDirectory()` с `0` сетевыми вызовами
и никогда не затрагивают боевую директорию `.lgraph_runtime` или `~/.gemini`.
Покрывает 8 групп из плана релиза: P0-1, P0-2, P1-3, P1-4, P1-5, P1-6, P2-7 и Track B.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any
from unittest import mock

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.mcpserver.exceptions import ToolError

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.analyzers.code_graph.scanner import index_project_directory
from backend.analyzers.impact_engine.preflight import run_contract_preflight
from backend.context_pack import ppr_cache
from backend.context_pack.token_and_seed_parser import estimate_tokens
from backend.mcp_server.compact_serializer import (
    MCP_JSON_MAX_CHARS,
    MCP_JSON_MAX_UTF8_BYTES,
    format_compact_impact_json,
    format_compact_inspect_json,
)
from backend.mcp_server.server import create_lgraph_mcp_server
from backend.mcp_server.tool_helpers import (
    execute_inspect_or_search,
    execute_verify_guardrails_report,
)
from backend.storage.cache_codec import (
    MAX_DECOMPRESSED_CACHE_BYTES,
    decode_cached_payload_text,
    load_file_cache_payloads_in_db,
)
from backend.storage.queries import GraphQueryService
from backend.storage.repository import GraphRepository
from backend.storage.schema import open_sqlite_connection
from backend.storage.telemetry_store import compute_daily_git_task_key, get_telemetry_db_path

PYTHON_EXE = str(PROJECT_ROOT / "backend" / "venv" / "Scripts" / "python.exe")
if not Path(PYTHON_EXE).is_file():
    PYTHON_EXE = sys.executable
MCP_ENTRY_SCRIPT = str(PROJECT_ROOT / "run_mcp_server.py")

EXPECTED_IMPACT_17_KEYS: frozenset[str] = frozenset({
    "touched_files", "unmatched_targets", "modified_c3_uris", "impacted_c3_uris",
    "signature_changes", "body_only_changes", "direct_dependents", "indirect_dependents",
    "cross_language_impacts", "related_tests", "red_zone_touched", "red_zone_items",
    "guardrail_violations", "bridge_coverage", "preflight", "summary_human_ru",
    "auto_reindexed_from_disk",
})


def _extract_mcp_text(call_result: Any) -> str:
    return "\n".join(p for item in (call_result.content or []) if (p := getattr(item, "text", "")))


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


def _init_git_commit(repo_dir: Path, message: str) -> str:
    _git(repo_dir, "init")
    _git(repo_dir, "config", "user.email", "v243-test@lgraph.local")
    _git(repo_dir, "config", "user.name", "Lgraph V243 Test")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", message)
    return _git(repo_dir, "rev-parse", "--short=7", "HEAD").lower()


def _create_heavy_p0_1_repo(base_dir: Path) -> Path:
    """Создаёт реальный git-проект: 150 мостов, 60 зависимых, 35 DTO, 30 партнёров и broken bridge."""
    repo = base_dir / "heavy_p01"
    for rel in ("backend/api", "backend/services", "frontend/src/consumers"):
        (repo / rel).mkdir(parents=True)

    schema_lines = ["from pydantic import BaseModel\n"]
    for i in range(35):
        schema_lines.append(f"class ContractDto{i:02d}(BaseModel):\n    field_a: str\n    count_val: int\n")
    (repo / "backend" / "schemas.py").write_text("\n".join(schema_lines), encoding="utf-8")

    dto_imports = ", ".join(f"ContractDto{i:02d}" for i in range(35))
    route_lines = [
        "from fastapi import APIRouter",
        f"from backend.schemas import {dto_imports}",
        'router = APIRouter(prefix="/api/v1")\n',
    ]
    for i in range(150):
        if i < 35:
            route_lines.append(
                f'@router.post("/ep_{i:03d}")\n'
                f"async def handle_ep_{i:03d}(body: ContractDto{i:02d}) -> ContractDto{i:02d}:\n"
                f"    return body\n"
            )
        else:
            route_lines.append(
                f'@router.get("/ep_{i:03d}")\n'
                f"async def handle_ep_{i:03d}() -> dict:\n"
                f'    return {{"idx": {i}}}\n'
            )
    route_lines.append('@router.get("/will_break")\nasync def will_break() -> dict:\n    return {"ok": True}\n')
    (repo / "backend" / "api" / "routes.py").write_text("\n".join(route_lines), encoding="utf-8")

    # 30 Python-зависимых сервисов
    for i in range(30):
        (repo / "backend" / "services" / f"svc_{i:02d}.py").write_text(
            f"from backend.schemas import ContractDto{i:02d}\n\n"
            f"def use_dto_{i:02d}(x: ContractDto{i:02d}) -> str:\n    return x.field_a\n",
            encoding="utf-8",
        )

    # 30 TS-файлов по 5 вызовов = 150 мостов + 1 broken bridge + кириллические unmatched/dynamic вызовы
    for i in range(30):
        calls: list[str] = []
        for j in range(5):
            ep_idx = i + j * 30
            if ep_idx < 35:
                calls.append(f"  await fetch('/api/v1/ep_{ep_idx:03d}', {{ method: 'POST' }});")
            else:
                calls.append(f"  await fetch('/api/v1/ep_{ep_idx:03d}');")
        if i == 0:
            calls.append("  await fetch('/api/v1/will_break');")
            calls.append("  await fetch('/api/v1/неизвестный_маршрут_кириллица');")
            calls.append("  await fetch(dynUrl);")
        body = "\n".join(calls)
        (repo / "frontend" / "src" / "consumers" / f"c_{i:02d}.ts").write_text(
            f"export async function runConsumer{i:02d}(dynUrl: string) {{\n{body}\n}}\n",
            encoding="utf-8",
        )

    _init_git_commit(repo, "initial heavy p0-1 graph")

    # Изменяем сигнатуры всех 35 DTO и удаляем `/api/v1/will_break` для broken_bridge_vs_head
    mutated_schema = ["from pydantic import BaseModel\n"]
    for i in range(35):
        mutated_schema.append(
            f"class ContractDto{i:02d}(BaseModel):\n    field_a: int\n    count_val: float\n    added_flag: bool\n"
        )
    (repo / "backend" / "schemas.py").write_text("\n".join(mutated_schema), encoding="utf-8")
    (repo / "backend" / "api" / "routes.py").write_text("\n".join(route_lines[:-1]), encoding="utf-8")
    return repo


class LgraphV243QualityAndCompactnessTests(unittest.TestCase):
    def setUp(self) -> None:
        ppr_cache.clear_ppr_caches()

    def tearDown(self) -> None:
        ppr_cache.clear_ppr_caches()

    def test_01_p0_1_compact_mcp_json_and_live_stdio(self) -> None:
        """Group 1 (P0-1): бюджет <=6500 симв / <=7200 Б UTF-8, 17 ключей, non-mutation, exact omitted_counts, live stdio."""
        # 1. Контрактный стресс-тест сериализатора (150 мостов, 60 зависимых, 35 сигнатур, 30 партнёров, алиас bridge_coverage)
        shared_bc: dict[str, Any] = {
            "total_client_calls": 152, "matched_static": 150, "unmatched_static": 1, "unresolved_dynamic": 1,
            "coverage_ratio": 0.9868,
            "unresolved_samples": [f"динамический_вызов_{i}_кириллица" for i in range(12)],
            "unmatched_samples": [f"/api/v1/неизвестный_маршрут_{i}_тест" for i in range(12)],
        }
        cross = [
            {"changed_uri": f"py://backend/api/routes.py#h{i}", "impacted_uri": f"ts://frontend/c{i}.ts#f{i}",
             "direction": "backend_to_frontend", "via": f"HTTP:/api/v1/ep_{i:03d}", "confidence_tier": "exact"}
            for i in range(148)
        ] + [
            {"changed_uri": "py://backend/api/routes.py#broken_a", "impacted_uri": "ts://frontend/c0.ts#run",
             "direction": "broken_bridge_vs_head", "via": "BROKEN_HTTP:/api/v1/broken_a", "confidence_tier": "exact"},
            {"changed_uri": "py://backend/api/routes.py#broken_b", "impacted_uri": "ts://frontend/c1.ts#run",
             "direction": "broken_bridge_vs_head", "via": "BROKEN_HTTP:/api/v1/broken_b", "confidence_tier": "exact"},
        ]
        synth_report: dict[str, Any] = {
            "touched_files": [f"backend/mod_{i:02d}.py" for i in range(12)],
            "unmatched_targets": [f"missing/target_{i}.py" for i in range(6)],
            "modified_c3_uris": [f"c3://domain/backend/m{i}" for i in range(6)],
            "impacted_c3_uris": [f"c3://domain/frontend/m{i}" for i in range(8)],
            "signature_changes": [
                {"uri": f"py://backend/schemas.py#Dto{i:02d}", "rel_path": "backend/schemas.py", "name": f"Dto{i:02d}",
                 "change_kind": "signature_modified",
                 "old_signature": f"class Dto{i:02d}(BaseModel): " + ("a: str, " * 35),
                 "new_signature": f"class Dto{i:02d}(BaseModel): " + ("a: int, " * 35)}
                for i in range(35)
            ],
            "body_only_changes": [{"uri": f"py://backend/b.py#f{i}", "rel_path": "backend/b.py"} for i in range(10)],
            "direct_dependents": [
                {"uri": f"py://backend/dep_{i:02d}.py", "rel_path": f"backend/dep_{i:02d}.py",
                 "edge_types": ["IMPORTS"], "confidence_tier": "verified", "min_depth": 1, "extra_noise": "x" * 120}
                for i in range(60)
            ],
            "indirect_dependents": [
                {"uri": f"py://backend/ind_{i:02d}.py", "rel_path": f"backend/ind_{i:02d}.py",
                 "edge_types": ["CALLS"], "confidence_tier": "verified", "min_depth": 2}
                for i in range(25)
            ],
            "cross_language_impacts": cross,
            "related_tests": [
                {"uri": f"py://backend/tests/t_{i}.py", "rel_path": f"backend/tests/t_{i}.py",
                 "edge_types": ["IMPORTS"], "confidence_tier": "verified", "min_depth": 1}
                for i in range(15)
            ],
            "red_zone_touched": True,
            "red_zone_items": [f"backend/auth/guard_{i}.py" for i in range(8)],
            "guardrail_violations": [],
            "bridge_coverage": shared_bc,
            "preflight": {
                "passed": False,
                "bridge_coverage": shared_bc,
                "unupdated_contract_partners": [
                    {"changed_uri": f"py://backend/schemas.py#Dto{i:02d}", "changed_rel_path": "backend/schemas.py",
                     "change_kind": "signature_modified", "partner_uri": f"ts://frontend/c{i:02d}.ts#fn",
                     "partner_rel_path": f"frontend/c{i:02d}.ts", "via": "BRIDGES_TO:/api/v1/ep", "confidence_tier": "exact"}
                    for i in range(30)
                ],
                "broken_bridges_vs_head": [
                    {"protocol": "HTTP", "endpoint": "/api/v1/broken_a", "src_uri": "ts://frontend/c0.ts#run",
                     "dst_uri": "py://backend/api/routes.py#broken_a", "reason": "removed"}
                ],
                "broken_callers_vs_head": [],
                "capsule_recall": {"edited_but_omitted_uris": [f"py://backend/om_{i}.py" for i in range(6)]},
            },
            "summary_human_ru": "Изменено файлов: 12. Контур критического риска (🔴): ЗАТРОНУТ. Preflight контрактов: ⚠️ WARNING.",
            "auto_reindexed_from_disk": True,
        }
        snapshot_before = copy.deepcopy(synth_report)
        compact_impact = format_compact_impact_json(synth_report)
        self.assertEqual(synth_report, snapshot_before, "format_compact_impact_json must not mutate input dict")
        self.assertLessEqual(len(compact_impact), MCP_JSON_MAX_CHARS)
        self.assertLessEqual(len(compact_impact.encode("utf-8")), MCP_JSON_MAX_UTF8_BYTES)

        parsed_synth = json.loads(compact_impact)
        self.assertTrue(EXPECTED_IMPACT_17_KEYS.issubset(parsed_synth.keys()))
        self.assertIs(parsed_synth["preflight"]["passed"], False)
        self.assertEqual(parsed_synth["bridge_coverage"]["total_client_calls"], 152)
        self.assertTrue(parsed_synth["cross_language_impacts"])
        self.assertEqual(parsed_synth["cross_language_impacts"][0]["direction"], "broken_bridge_vs_head")

        om = parsed_synth.get("omitted_counts") or {}
        self.assertGreater(om.get("direct_dependents", 0), 0)
        self.assertGreater(om.get("cross_language_impacts", 0), 0)

        def _lookup_path(root_obj: dict[str, Any], dotted: str) -> list[Any]:
            cur: Any = root_obj
            for part in dotted.split("."):
                cur = cur[part]
            return cur

        for om_key, om_val in om.items():
            orig_len = len(_lookup_path(snapshot_before, om_key))
            kept_len = len(_lookup_path(parsed_synth, om_key))
            self.assertEqual(kept_len + om_val, orig_len, f"Exact omitted_counts mismatch for {om_key}")

        # 2. Контрактный стресс-тест inspect_node_or_search с 2000-симв кириллическим summary_ru
        synth_passport: dict[str, Any] = {
            "mode": "exact_node_passport", "uri": "py://backend/api/routes.py", "node_type": "File",
            "name": "routes.py", "rel_path": "backend/api/routes.py", "lines": "1-900", "risk_level": "critical",
            "pattern_tag": "Шлюз API", "signature": "def big_fn(" + ", ".join(f"p{i}: str" for i in range(80)) + ")",
            "summary_ru": "Кириллический паспорт критического шлюза маршрутизации. " * 40,
            "children_symbols": [
                {"uri": f"py://backend/api/routes.py#h{i}", "node_type": "Function", "lines": f"{i}-{i+3}",
                 "signature": f"async def h{i}(payload: ContractDto{i:02d}) -> dict:" + (" # описание" * 10)}
                for i in range(40)
            ],
            "cross_language_bridges": [
                {"src_uri": f"ts://frontend/c{i}.ts#f", "dst_uri": f"py://backend/api/routes.py#h{i}",
                 "edge_type": "BRIDGES_TO", "evidence": f"HTTP POST /api/v1/ep_{i:03d}"}
                for i in range(25)
            ],
            "inbound_dependents": [{"uri": f"ts://frontend/c{i}.ts", "depth": 1} for i in range(25)],
            "outbound_dependencies": [{"uri": f"py://backend/s{i}.py", "depth": 1} for i in range(25)],
        }
        synth_passport["summary_ru"] = synth_passport["summary_ru"][:2000]
        passport_before = copy.deepcopy(synth_passport)
        compact_inspect = format_compact_inspect_json(synth_passport)
        self.assertEqual(synth_passport, passport_before, "format_compact_inspect_json must not mutate input dict")
        self.assertLessEqual(len(compact_inspect), MCP_JSON_MAX_CHARS)
        self.assertLessEqual(len(compact_inspect.encode("utf-8")), MCP_JSON_MAX_UTF8_BYTES)
        parsed_passport = json.loads(compact_inspect)
        self.assertEqual(parsed_passport["mode"], "exact_node_passport")
        self.assertIn("omitted_counts", parsed_passport)

        # 3. Живой `stdio` MCP-сервер на реальном тяжёлом git-проекте
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            rt_dir = tmp / "mcp_rt"
            rt_dir.mkdir()
            heavy_repo = _create_heavy_p0_1_repo(tmp)
            cyr_2000 = ("Архитектурный паспорт шлюза маршрутизации FastAPI с кириллицей. " * 35)[:2000]

            async def _run_live_stdio() -> None:
                env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "LGRAPH_ALLOWED_ROOTS")}
                env["LGRAPH_RUNTIME_DIR"] = str(rt_dir)
                params = StdioServerParameters(command=PYTHON_EXE, args=[MCP_ENTRY_SCRIPT], env=env, cwd=str(tmp))
                async with stdio_client(params) as (read_stream, write_stream):
                    async with ClientSession(read_stream, write_stream) as session:
                        await session.initialize()
                        idx_res = await session.call_tool("open_or_index_project", {"project_root": str(heavy_repo)})
                        self.assertFalse(idx_res.is_error, msg=_extract_mcp_text(idx_res))

                        note_res = await session.call_tool("save_architectural_note", {
                            "project_root_or_id": str(heavy_repo),
                            "target_uri": "backend/api/routes.py",
                            "summary_ru": cyr_2000,
                            "risk_level": "critical",
                        })
                        self.assertFalse(note_res.is_error, msg=_extract_mcp_text(note_res))

                        imp_res = await session.call_tool("simulate_change_impact", {
                            "project_root_or_id": str(heavy_repo),
                            "target_uris_or_paths": ["backend/schemas.py", "backend/api/routes.py"],
                        })
                        self.assertFalse(imp_res.is_error, msg=_extract_mcp_text(imp_res))
                        raw_imp = _extract_mcp_text(imp_res)
                        self.assertLessEqual(len(raw_imp), MCP_JSON_MAX_CHARS)
                        self.assertLessEqual(len(raw_imp.encode("utf-8")), MCP_JSON_MAX_UTF8_BYTES)
                        imp_data = json.loads(raw_imp)
                        self.assertTrue(EXPECTED_IMPACT_17_KEYS.issubset(imp_data.keys()))
                        self.assertIs(imp_data["preflight"]["passed"], False)
                        self.assertGreaterEqual(int(imp_data["bridge_coverage"]["total_client_calls"]), 150)
                        self.assertTrue(imp_data["cross_language_impacts"])
                        self.assertEqual(imp_data["cross_language_impacts"][0]["direction"], "broken_bridge_vs_head")
                        self.assertTrue(imp_data["preflight"]["broken_bridges_vs_head"])
                        self.assertGreaterEqual(int((imp_data.get("omitted_counts") or {}).get("cross_language_impacts", 0)), 150)

                        ins_res = await session.call_tool("inspect_node_or_search", {
                            "project_root_or_id": str(heavy_repo),
                            "query_or_uri": "py://backend/api/routes.py",
                        })
                        self.assertFalse(ins_res.is_error, msg=_extract_mcp_text(ins_res))
                        raw_ins = _extract_mcp_text(ins_res)
                        self.assertLessEqual(len(raw_ins), MCP_JSON_MAX_CHARS)
                        self.assertLessEqual(len(raw_ins.encode("utf-8")), MCP_JSON_MAX_UTF8_BYTES)
                        ins_data = json.loads(raw_ins)
                        self.assertEqual(ins_data["mode"], "exact_node_passport")
                        self.assertEqual(ins_data["uri"], "py://backend/api/routes.py")

            asyncio.run(_run_live_stdio())

    def test_02_p0_2_basesettings_and_fastapi_di_filter(self) -> None:
        """Group 2 (P0-2): BaseSettings + Depends/Annotated/Security дают 0 ложных партнёров, а BaseModel DTO ловится."""
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            repo_dir = tmp / "di_proj"
            (repo_dir / "backend" / "api").mkdir(parents=True)
            (repo_dir / "frontend" / "src").mkdir(parents=True)

            settings_py = repo_dir / "backend" / "settings.py"
            schemas_py = repo_dir / "backend" / "schemas.py"
            routes_py = repo_dir / "backend" / "api" / "routes.py"

            settings_py.write_text(
                "from pydantic_settings import BaseSettings\n\n"
                "class AppSettings(BaseSettings):\n    api_host: str = '127.0.0.1'\n\n"
                "class LegacySettings(BaseSettings):\n    legacy_mode: bool = False\n\n"
                "def get_settings() -> AppSettings:\n    return AppSettings()\n\n"
                "def get_legacy() -> LegacySettings:\n    return LegacySettings()\n",
                encoding="utf-8",
            )
            schemas_py.write_text(
                "from pydantic import BaseModel\n\n"
                "class OrderBody(BaseModel):\n    order_id: int\n    amount: float\n\n"
                "class AuthCtx(BaseModel):\n    subject: str\n\n"
                "def get_auth() -> AuthCtx:\n    return AuthCtx(subject='u1')\n",
                encoding="utf-8",
            )
            routes_py.write_text(
                "from typing import Annotated\nimport fastapi\n"
                "from fastapi import APIRouter, Body, Depends, Security\n"
                "from backend.schemas import AuthCtx, OrderBody, get_auth\n"
                "from backend.settings import AppSettings, LegacySettings, get_legacy, get_settings\n\n"
                'router = APIRouter(prefix="/api/orders")\n\n'
                '@router.post("/create")\n'
                "async def create_order(\n"
                "    body: Annotated[OrderBody, Body()],\n"
                "    cfg: AppSettings = Depends(get_settings),\n"
                "    cfg_ann: Annotated[AppSettings, Depends(get_settings)] = None,\n"
                "    auth: AuthCtx = Security(get_auth),\n"
                "    leg: LegacySettings = fastapi.Depends(get_legacy),\n"
                ") -> dict:\n    return {'ok': True}\n",
                encoding="utf-8",
            )
            (repo_dir / "frontend" / "src" / "orders.ts").write_text(
                "export async function createOrder() {\n"
                "  return fetch('/api/orders/create', { method: 'POST' });\n"
                "}\n",
                encoding="utf-8",
            )
            _init_git_commit(repo_dir, "initial di proj")

            db_path = tmp / "p02.sqlite3"
            repo, queries = GraphRepository(db_path), GraphQueryService(db_path)
            pid = str(index_project_directory(repo_dir, repo)["project_id"])

            app_cfg_nd = queries.get_node_by_uri(pid, "py://backend/settings.py#AppSettings")
            order_nd = queries.get_node_by_uri(pid, "py://backend/schemas.py#OrderBody")
            self.assertIsNotNone(app_cfg_nd)
            self.assertIsNotNone(order_nd)
            assert app_cfg_nd is not None and order_nd is not None
            self.assertEqual(app_cfg_nd["node_type"], "Class")
            self.assertTrue(app_cfg_nd["meta"].get("is_settings"))
            self.assertEqual(order_nd["node_type"], "DataContract")

            # A. Изменение AppSettings, удаление LegacySettings и правка Security-зависимости AuthCtx -> 0 ложных партнёров
            settings_py.write_text(
                "from pydantic_settings import BaseSettings\n\n"
                "class AppSettings(BaseSettings):\n    api_host: str = '0.0.0.0'\n    timeout_ms: int = 5000\n\n"
                "def get_settings() -> AppSettings:\n    return AppSettings()\n",
                encoding="utf-8",
            )
            schemas_py.write_text(
                "from pydantic import BaseModel\n\n"
                "class OrderBody(BaseModel):\n    order_id: int\n    amount: float\n\n"
                "class AuthCtx(BaseModel):\n    subject: str\n    scope: str\n\n"
                "def get_auth() -> AuthCtx:\n    return AuthCtx(subject='u1', scope='read')\n",
                encoding="utf-8",
            )
            index_project_directory(repo_dir, repo)
            pf_di = run_contract_preflight(pid, repo_dir, queries)
            self.assertEqual(pf_di["unupdated_contract_partners"], [])

            # B. Изменение реального BaseModel DTO (через `Annotated[OrderBody, Body()]`) по-прежнему ловит партнёра TS
            schemas_py.write_text(
                "from pydantic import BaseModel\n\n"
                "class OrderBody(BaseModel):\n    order_id: int\n    amount: float\n    currency: str\n\n"
                "class AuthCtx(BaseModel):\n    subject: str\n    scope: str\n\n"
                "def get_auth() -> AuthCtx:\n    return AuthCtx(subject='u1', scope='read')\n",
                encoding="utf-8",
            )
            index_project_directory(repo_dir, repo)
            pf_dto = run_contract_preflight(pid, repo_dir, queries)
            self.assertFalse(pf_dto["passed"])
            partners = pf_dto["unupdated_contract_partners"]
            self.assertTrue(
                any(p["changed_uri"] == "py://backend/schemas.py#OrderBody" and p["partner_rel_path"] == "frontend/src/orders.ts" for p in partners),
                msg=f"Expected OrderBody partner in {partners}",
            )

    def test_03_p1_3_notes_canonicalization_security_staleness_and_migration(self) -> None:
        """Group 3 (P1-3): канонизация, безопасность, защита от перезаписи File, legacy v2.4.2, хэши, миграция, risk и подсказки."""
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            proj = tmp / "notes_proj"
            (proj / "backend" / "api").mkdir(parents=True)
            (proj / "frontend" / "src" / "components" / "graph").mkdir(parents=True)
            routes_py = proj / "backend" / "api" / "routes.py"
            routes_py.write_text(
                "def ping(x: int) -> int:\n    return x + 1\n",
                encoding="utf-8",
            )
            (proj / "frontend" / "src" / "components" / "graph" / "Canvas.tsx").write_text(
                "export function Canvas() { return null; }\n",
                encoding="utf-8",
            )

            rt_dir = tmp / "rt"
            rt_dir.mkdir()
            db_path = rt_dir / "lgraph.sqlite3"
            repo, queries = GraphRepository(db_path), GraphQueryService(db_path)
            pid = str(index_project_directory(proj, repo)["project_id"])
            mcp = create_lgraph_mcp_server(runtime_dir=rt_dir)
            save_note_tool = mcp._tool_manager._tools["save_architectural_note"].fn

            # 1. Сырой путь и `#L10-L20` -> `py://backend/api/routes.py`; папка -> `c3://domain/frontend/components/graph`
            c_raw, ex_raw, _ = queries.resolve_note_target_uri(pid, "backend/api/routes.py", project_root=proj)
            c_line, ex_line, _ = queries.resolve_note_target_uri(pid, "backend/api/routes.py#L10-L20", project_root=proj)
            self.assertEqual((c_raw, ex_raw), ("py://backend/api/routes.py", True))
            self.assertEqual((c_line, ex_line), ("py://backend/api/routes.py", True))

            # Детерминизм ORDER BY при совпадении rel_path у DomainModule
            with closing(open_sqlite_connection(db_path)) as conn:
                with conn:
                    conn.execute(
                        "INSERT INTO nodes (project_id, uri, node_type, name, rel_path, c4_level, risk_level) "
                        "VALUES (?, ?, 'DomainModule', 'ZExtra', 'frontend/src/components/graph', 3, 'low')",
                        (pid, "c3://domain/z_extra_domain"),
                    )
            c_dir, ex_dir, _ = queries.resolve_note_target_uri(pid, "frontend/src/components/graph", project_root=proj)
            self.assertEqual((c_dir, ex_dir), ("c3://domain/frontend/components/graph", True))

            # 2. Валидация небезопасных путей и неподдерживаемых расширений (`ValueError` / `ToolError`)
            for bad_uri in (
                "../../etc/passwd",
                "py://../../etc/passwd",
                "py:///etc/passwd",
                "py://C:/Windows/win.ini",
                "backend/foo.go#bar",
            ):
                with self.assertRaises(ValueError, msg=f"Must reject {bad_uri!r}"):
                    queries.resolve_note_target_uri(pid, bad_uri, project_root=proj)
                with self.assertRaises(ToolError, msg=f"MCP tool must reject {bad_uri!r}"):
                    save_note_tool(str(proj), bad_uri, "Попытка", "")
            with self.assertRaises(ValueError):
                queries.resolve_note_target_uri(pid, "../../etc/passwd", project_root=None)
            # P2-1: URL-декодированный `%00` через `file://` обязан отклоняться
            null_file_uri = proj.resolve().as_uri() + "/backend/api/routes%00.py"
            with self.assertRaises(ValueError, msg="Must reject %00 in file:// URI"):
                queries.resolve_note_target_uri(pid, null_file_uri, project_root=proj)

            # 3. Опечатка `backend/api/routes.py#missing_fn` НЕ перезаписывает File-заметку
            save_note_tool(str(proj), "backend/api/routes.py#L10-L20", "Паспорт файла routes", "low")
            typo_reply = save_note_tool(str(proj), "backend/api/routes.py#missing_fn", "Заметка на опечатку", "")
            self.assertIn("⚠️ Примечание", typo_reply)
            notes_map = {n["target_uri"]: n for n in queries.get_architectural_notes(pid)}
            self.assertEqual(notes_map["py://backend/api/routes.py"]["summary_ru"], "Паспорт файла routes")
            self.assertEqual(notes_map["py://backend/api/routes.py#missing_fn"]["summary_ru"], "Заметка на опечатку")

            # 4. Старая заметка v2.4.2 (`target_body_hash == ""`, `target_signature_hash == ""`) НЕ становится ложно [STALE]
            with closing(open_sqlite_connection(db_path)) as conn:
                with conn:
                    conn.execute(
                        "UPDATE architectural_notes SET target_signature_hash = '', target_body_hash = '', ttl_days = 0 "
                        "WHERE project_id = ? AND target_uri = ?",
                        (pid, "py://backend/api/routes.py"),
                    )
            legacy_notes = {n["target_uri"]: n for n in queries.get_architectural_notes(pid)}
            self.assertFalse(legacy_notes["py://backend/api/routes.py"]["is_stale"])
            self.assertEqual(legacy_notes["py://backend/api/routes.py"]["stale_reason"], "")

            # 5. Правка тела НЕ устаревает File/DomainModule; правка сигнатуры устаревает ОБА
            save_note_tool(str(proj), "backend/api/routes.py", "Свежий паспорт файла", "low")
            save_note_tool(str(proj), "c3://domain/backend/api", "Свежий паспорт домена", "medium")
            routes_py.write_text("def ping(x: int) -> int:\n    return x + 2\n", encoding="utf-8")
            index_project_directory(proj, repo)
            after_body = {n["target_uri"]: n for n in queries.get_architectural_notes(pid)}
            self.assertFalse(after_body["py://backend/api/routes.py"]["is_stale"])
            self.assertFalse(after_body["c3://domain/backend/api"]["is_stale"])

            routes_py.write_text("def ping(x: int, tag: str = 'v2') -> str:\n    return f'{tag}:{x}'\n", encoding="utf-8")
            index_project_directory(proj, repo)
            after_sig = {n["target_uri"]: n for n in queries.get_architectural_notes(pid)}
            self.assertTrue(after_sig["py://backend/api/routes.py"]["is_stale"])
            self.assertEqual(after_sig["py://backend/api/routes.py"]["stale_reason"], "signature_changed")
            self.assertTrue(after_sig["c3://domain/backend/api"]["is_stale"])
            self.assertEqual(after_sig["c3://domain/backend/api"]["stale_reason"], "signature_changed")

            # 6. Авто-миграция сырой записи ДО `notes_by_uri` -> сразу в `nodes_fts` за 1 индексацию
            with closing(open_sqlite_connection(db_path)) as conn:
                with conn:
                    conn.execute("DELETE FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (pid, "py://backend/api/routes.py"))
                    conn.execute(
                        "INSERT INTO architectural_notes (project_id, target_uri, summary_ru, risk_level, updated_at_iso) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (pid, "backend/api/routes.py", "МигрированныйМаркерПоискаFts", "low", "2026-01-01T00:00:00+00:00"),
                    )
            index_project_directory(proj, repo)
            fts_hits = queries.search_nodes(pid, "МигрированныйМаркерПоискаFts", limit=5)
            self.assertTrue(any(h["uri"] == "py://backend/api/routes.py" for h in fts_hits))
            with closing(open_sqlite_connection(db_path)) as conn:
                raw_left = conn.execute(
                    "SELECT COUNT(*) AS c FROM architectural_notes WHERE project_id = ? AND target_uri = ?",
                    (pid, "backend/api/routes.py"),
                ).fetchone()["c"]
            self.assertEqual(int(raw_left), 0)

            # 7. Наследование `risk_level` из `legacy_raw_uri` мгновенно обновляет `nodes.risk_level` без переиндексации
            with closing(open_sqlite_connection(db_path)) as conn:
                with conn:
                    conn.execute("DELETE FROM architectural_notes WHERE project_id = ? AND target_uri = ?", (pid, "py://backend/api/routes.py"))
                    conn.execute("UPDATE nodes SET risk_level = 'low' WHERE project_id = ? AND uri = ?", (pid, "py://backend/api/routes.py"))
                    conn.execute(
                        "INSERT INTO architectural_notes (project_id, target_uri, summary_ru, risk_level, updated_at_iso) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (pid, "backend/api/routes.py", "Старый крит", "critical", "2026-01-01T00:00:00+00:00"),
                    )
            save_note_tool(str(proj), "backend/api/routes.py", "Обновлённый паспорт без явного риска", "")
            nd_now = queries.get_node_by_uri(pid, "py://backend/api/routes.py")
            assert nd_now is not None
            self.assertEqual(nd_now["risk_level"], "critical")

            # 8. Несуществующий `c3://domain/wrong/deep` возвращает подсказки ближайших URI
            miss_uri, miss_exists, suggestions = queries.resolve_note_target_uri(pid, "c3://domain/wrong/deep", project_root=proj)
            self.assertEqual((miss_uri, miss_exists), ("c3://domain/wrong/deep", False))
            self.assertTrue(suggestions)
            self.assertTrue(all(s.startswith("c3://domain/") for s in suggestions))
            miss_reply = save_note_tool(str(proj), "c3://domain/wrong/deep", "Проверка подсказок", "")
            self.assertIn("⚠️ Примечание", miss_reply)
            self.assertIn(suggestions[0], miss_reply)

    def test_04_p1_4_skill_budget_parity_and_agents_cheat_sheet(self) -> None:
        """Group 4 (P1-4): SKILL.md <= 800 токенов, побайтово идентичен, без domain://<; AGENTS.md с 6 сигнатурами."""
        plugin_skill = PROJECT_ROOT / "antigravity-plugin" / "lgraph-intelligence" / "skills" / "system-intelligence" / "SKILL.md"
        local_skill = PROJECT_ROOT / ".agent" / "skills" / "system-intelligence" / "SKILL.md"
        agents_md = PROJECT_ROOT / "antigravity-plugin" / "lgraph-intelligence" / "rules" / "AGENTS.md"

        self.assertEqual(plugin_skill.read_bytes(), local_skill.read_bytes())
        skill_txt = plugin_skill.read_text(encoding="utf-8")
        self.assertLessEqual(estimate_tokens(skill_txt), 800)
        self.assertIn("c3://domain/", skill_txt)
        self.assertNotIn("domain://<", skill_txt)

        agents_txt = agents_md.read_text(encoding="utf-8")
        for expected_sig in (
            "open_or_index_project(project_root)",
            "get_context_pack(project_root_or_id",
            "inspect_node_or_search(project_root_or_id",
            "simulate_change_impact(project_root_or_id",
            "verify_architecture_rules(project_root_or_id",
            "save_architectural_note(project_root_or_id",
        ):
            self.assertIn(expected_sig, agents_txt)

    def test_05_p1_5_fts5_constants_all_backend_routes_and_hint(self) -> None:
        """Group 5 (P1-5): FTS5 находит UPPER_CASE (Py + TS), __all__ и backend-only FastAPI роут; 0-hit даёт hint."""
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            proj = tmp / "fts_proj"
            (proj / "backend" / "api").mkdir(parents=True)
            (proj / "frontend" / "src").mkdir(parents=True)

            (proj / "backend" / "api" / "chats.py").write_text(
                "from fastapi import APIRouter\n\n"
                "READ_METRICS_MAX_VIEW_MS = 5000\n"
                '__all__ = ["EXPORTED_CHAT_ORCHESTRATOR"]\n\n'
                'router = APIRouter(prefix="/api/v1/chats")\n\n'
                '@router.post("/start")\n'
                "async def start_chat_session() -> dict:\n"
                '    return {"started": True}\n',
                encoding="utf-8",
            )
            (proj / "frontend" / "src" / "constants.ts").write_text(
                "export const FRONTEND_RETRY_BACKOFF_MS = 1500;\n",
                encoding="utf-8",
            )

            db_path = tmp / "fts.sqlite3"
            repo, queries = GraphRepository(db_path), GraphQueryService(db_path)
            pid = str(index_project_directory(proj, repo)["project_id"])

            def _search(q: str) -> dict[str, Any]:
                return json.loads(execute_inspect_or_search(pid, proj, queries, q))

            py_const = _search("READ_METRICS_MAX_VIEW_MS")
            self.assertGreaterEqual(py_const["count"], 1)
            self.assertTrue(any(r["uri"] == "py://backend/api/chats.py" for r in py_const["results"]))

            ts_const = _search("FRONTEND_RETRY_BACKOFF_MS")
            self.assertGreaterEqual(ts_const["count"], 1)
            self.assertTrue(any(r["uri"] == "ts://frontend/src/constants.ts" for r in ts_const["results"]))

            all_hit = _search("EXPORTED_CHAT_ORCHESTRATOR")
            self.assertGreaterEqual(all_hit["count"], 1)
            self.assertTrue(any(r["uri"] == "py://backend/api/chats.py" for r in all_hit["results"]))

            # Backend-only FastAPI маршрут (без единого TS-моста!)
            route_hit = _search("chats/start")
            self.assertGreaterEqual(route_hit["count"], 1)
            self.assertTrue(
                any("backend/api/chats.py" in r["uri"] for r in route_hit["results"]),
                msg=f"Backend-only route not found: {route_hit}",
            )

            zero_hit = _search("nonexistent_symbol_zz_404_token")
            self.assertEqual(zero_hit["count"], 0)
            self.assertIn("hint", zero_hit)
            self.assertTrue(str(zero_hit["hint"]).strip())

    def test_06_p1_6_full_verify_telemetry_git_worktree_and_clean_tree(self) -> None:
        """Group 6 (P1-6 + P2-2): полный verify_architecture_rules без only_paths, YYYY-MM-DD:<sha7>, worktree commondir, clean tree."""
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)
            repo_dir = tmp / "tel_repo"
            (repo_dir / "backend").mkdir(parents=True)
            svc_py = repo_dir / "backend" / "service.py"
            svc_py.write_text("def run_job() -> int:\n    return 1\n", encoding="utf-8")
            head_sha7 = _init_git_commit(repo_dir, "initial telemetry repo")

            expected_key = compute_daily_git_task_key(repo_dir)
            self.assertRegex(expected_key, r"^\d{4}-\d{2}-\d{2}:[0-9a-f]{7}$")
            self.assertTrue(expected_key.endswith(f":{head_sha7}"))

            db_path = tmp / "tel.sqlite3"
            tel_db = get_telemetry_db_path(db_path)
            repo, queries = GraphRepository(db_path), GraphQueryService(db_path)
            pid = str(index_project_directory(repo_dir, repo)["project_id"])
            queries.record_capsule_pack(pid, 1, ["py://backend/service.py#run_job"], [], task_key=expected_key)

            # 1. На чистом git-дереве (0 изменённых файлов) пустая строка `edited_count=0` НЕ пишется (P2-2)
            clean_rep = execute_verify_guardrails_report(pid, repo_dir, queries, only_paths=None, auto_reindexed=False)
            self.assertIn("ALL GUARDRAILS PASSED", clean_rep)
            self.assertFalse(tel_db.is_file(), "Clean git tree must not flush empty edited_count=0 telemetry row")

            # 2. После правки файла полный verify БЕЗ only_paths сбрасывает телеметрию под `YYYY-MM-DD:<sha7>`
            svc_py.write_text("def run_job() -> int:\n    return 2\n", encoding="utf-8")
            index_project_directory(repo_dir, repo)
            dirty_rep = execute_verify_guardrails_report(pid, repo_dir, queries, only_paths=None, auto_reindexed=False)
            self.assertIn("ALL GUARDRAILS PASSED", dirty_rep)
            self.assertTrue(tel_db.is_file())
            with closing(open_sqlite_connection(tel_db)) as conn:
                row = conn.execute(
                    "SELECT edited_uris_json, edit_recall FROM capsule_telemetry WHERE project_id = ? AND task_key = ?",
                    (pid, expected_key),
                ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(json.loads(row["edited_uris_json"]), ["backend/service.py"])
            self.assertAlmostEqual(float(row["edit_recall"]), 1.0, places=4)

            # 3. Реальный git worktree с `commondir` (включая packed-refs!)
            wt_dir = tmp / "wt_swarm"
            _git(repo_dir, "worktree", "add", str(wt_dir), "-b", "wt-telemetry-branch")
            try:
                self.assertTrue((wt_dir / ".git").is_file())
                self.assertEqual(compute_daily_git_task_key(wt_dir), expected_key)
                (wt_dir / "backend" / "service.py").write_text("def run_job() -> int:\n    return 3\n", encoding="utf-8")
                _git(wt_dir, "add", ".")
                _git(wt_dir, "commit", "-m", "worktree commit")
                _git(repo_dir, "pack-refs", "--all")
                wt_sha7 = _git(wt_dir, "rev-parse", "--short=7", "HEAD").lower()
                wt_key = compute_daily_git_task_key(wt_dir)
                self.assertRegex(wt_key, r"^\d{4}-\d{2}-\d{2}:[0-9a-f]{7}$")
                self.assertTrue(wt_key.endswith(f":{wt_sha7}"))
            finally:
                _git(repo_dir, "worktree", "remove", "--force", str(wt_dir))

            # 4. P1-2: промежуточный симлинк/NTFS Junction в цепочке `gitdir: link_parent/sub` блокируется ДО чтения HEAD
            fake_wt = tmp / "fake_wt_chain"
            sub_dir = fake_wt / "link_parent" / "sub"
            sub_dir.mkdir(parents=True)
            (sub_dir / "HEAD").write_text("1234567890abcdef1234567890abcdef12345678\n", encoding="utf-8")
            (fake_wt / ".git").write_text("gitdir: link_parent/sub\n", encoding="utf-8")
            self.assertTrue(compute_daily_git_task_key(fake_wt).endswith(":1234567"))

            link_parent_norm = os.path.normcase(os.path.abspath(str(fake_wt / "link_parent")))
            from backend.storage import telemetry_store as ts_mod
            real_is_reparse = ts_mod.is_reparse_or_symlink

            def _mock_chain_reparse(path: Path) -> bool:
                if os.path.normcase(os.path.abspath(str(path))) == link_parent_norm:
                    return True
                return real_is_reparse(path)

            with mock.patch("backend.storage.telemetry_store.is_reparse_or_symlink", side_effect=_mock_chain_reparse):
                self.assertTrue(compute_daily_git_task_key(fake_wt).endswith(":nogit"))

            # 5. P2-2: не-ASCII байт в SHA строки `packed-refs` строго отклоняется (без silent ignore)
            bad_packed = tmp / "bad_packed_refs"
            (bad_packed / ".git").mkdir(parents=True)
            (bad_packed / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (bad_packed / ".git" / "packed-refs").write_bytes(b"abcdef1\xff refs/heads/main\n")
            self.assertTrue(compute_daily_git_task_key(bad_packed).endswith(":nogit"))

    def test_07_p2_7_zlib_cache_minified_js_and_prune_ghosts(self) -> None:
        """Group 7 (P2-7): zlib-кэш + bomb/corrupt + legacy v2.4.2 БД, фильтр минифицированного JS и prune_missing_projects."""
        with tempfile.TemporaryDirectory() as tmp_str:
            tmp = Path(tmp_str)

            # 1. Zlib-кэш + bomb/corrupt + legacy v2.4.2 DB без колонки `cached_payload_zlib`
            proj_js = tmp / "proj_js"
            (proj_js / "frontend" / "assets").mkdir(parents=True)
            (proj_js / "frontend" / "src").mkdir(parents=True)
            (proj_js / "backend").mkdir(parents=True)
            (proj_js / "backend" / "large.py").write_text(
                "\n".join(f"def helper_fn_{i}(arg_a: int, arg_b: str = 'x') -> int:\n    return arg_a + {i}\n" for i in range(25)),
                encoding="utf-8",
            )
            (proj_js / "frontend" / "vendor.min.js").write_text("function v(){return 1;}\n", encoding="utf-8")
            (proj_js / "frontend" / "assets" / "index-BJw7nrt2.js").write_text("export const x = 1;\n", encoding="utf-8")
            (proj_js / "frontend" / "assets" / "index-old.js").write_text("export function manualLegacy() { return 1; }\n", encoding="utf-8")
            license_hdr = "/*\n" + (" * Copyright License Line for Bundle Header Verification\n" * 65) + " */\n"
            self.assertGreater(len(license_hdr.encode("utf-8")), 3500)
            minified_body = "var a=0;" + ("a+=1;function f(x){return x+1;}" * 750)
            self.assertGreater(len(minified_body.encode("utf-8")), 20_480)
            (proj_js / "frontend" / "assets" / "licensed_bundle.js").write_text(license_hdr + minified_body, encoding="utf-8")
            (proj_js / "frontend" / "src" / "app.js").write_text("export function startApp() { return 42; }\n", encoding="utf-8")

            db_path = tmp / "p27.sqlite3"
            repo, queries = GraphRepository(db_path), GraphQueryService(db_path)
            pid_js = str(index_project_directory(proj_js, repo)["project_id"])

            cache_map = repo.get_file_cache_map(pid_js)
            raw_json_str = cache_map["backend/large.py"]["cached_payload_json"]
            self.assertIn("nodes", json.loads(raw_json_str))
            with closing(open_sqlite_connection(db_path)) as conn:
                fc_row = conn.execute(
                    "SELECT cached_payload_json, cached_payload_zlib FROM file_cache WHERE project_id = ? AND rel_path = ?",
                    (pid_js, "backend/large.py"),
                ).fetchone()
            self.assertEqual(fc_row["cached_payload_json"], "")
            self.assertIsInstance(fc_row["cached_payload_zlib"], (bytes, bytearray))
            self.assertLess(len(fc_row["cached_payload_zlib"]), len(raw_json_str.encode("utf-8")))

            # Corrupt zlib & decompression bomb
            self.assertEqual(decode_cached_payload_text(b"\x78\x9c\xff\xffcorrupt", '{"ok":1}'), '{"ok":1}')
            self.assertEqual(decode_cached_payload_text(b"\x78\x9c\xff\xffcorrupt", None), "{}")
            bomb = zlib.compress(b"A" * (MAX_DECOMPRESSED_CACHE_BYTES + 4096), level=9)
            self.assertEqual(decode_cached_payload_text(bomb, '{"fallback":true}'), '{"fallback":true}')
            self.assertEqual(decode_cached_payload_text(bomb, None), "{}")

            # Legacy v2.4.2 SQLite без колонки `cached_payload_zlib`
            legacy_db = tmp / "legacy_v242.sqlite3"
            with closing(sqlite3.connect(str(legacy_db))) as lconn:
                lconn.execute(
                    "CREATE TABLE file_cache (project_id TEXT, rel_path TEXT, cached_payload_json TEXT)"
                )
                lconn.execute(
                    "INSERT INTO file_cache VALUES (?, ?, ?)",
                    ("proj_old", "backend/old.py", '{"py_imports": [], "fastapi_routes": []}'),
                )
                lconn.commit()
            loaded_legacy = load_file_cache_payloads_in_db(legacy_db, "proj_old")
            self.assertEqual(loaded_legacy["backend/old.py"], {"py_imports": [], "fastapi_routes": []})

            # P1-1: самоисцеление `scanner.py` при битом zlib или decompression bomb без смены mtime_ns/size_bytes
            heal_proj = tmp / "proj_selfheal"
            (heal_proj / "backend").mkdir(parents=True)
            heal_py = heal_proj / "backend" / "heal.py"
            heal_py.write_text("def heal_fn(v: int) -> int:\n    return v + 1\n", encoding="utf-8")
            heal_db = tmp / "selfheal.sqlite3"
            heal_repo, heal_queries = GraphRepository(heal_db), GraphQueryService(heal_db)
            pid_heal = str(index_project_directory(heal_proj, heal_repo)["project_id"])
            for bad_label, bad_blob, bump_mtime in (
                ("corrupt_fast1", b"\x78\x9c\xff\xffcorrupt", False),
                ("bomb_fast1", bomb, False),
                ("corrupt_fast2", b"\x78\x9c\xff\xffcorrupt", True),
            ):
                with closing(open_sqlite_connection(heal_db)) as hconn:
                    with hconn:
                        if bump_mtime:
                            hconn.execute(
                                "UPDATE file_cache SET cached_payload_zlib = ?, cached_payload_json = '', mtime_ns = mtime_ns - 1000 "
                                "WHERE project_id = ? AND rel_path = ?",
                                (bad_blob, pid_heal, "backend/heal.py"),
                            )
                        else:
                            hconn.execute(
                                "UPDATE file_cache SET cached_payload_zlib = ?, cached_payload_json = '' "
                                "WHERE project_id = ? AND rel_path = ?",
                                (bad_blob, pid_heal, "backend/heal.py"),
                            )
                healed = index_project_directory(heal_proj, heal_repo)
                self.assertGreaterEqual(int(healed["parsed_files"]), 1, msg=f"Self-heal failed for {bad_label}")
                self.assertEqual(int(healed["cache_hits"]), 0, msg=f"Broken cache hit falsely counted for {bad_label}")
                self.assertIsNotNone(heal_queries.get_node_by_uri(pid_heal, "py://backend/heal.py#heal_fn"))
                repaired = json.loads(heal_repo.get_file_cache_map(pid_heal)["backend/heal.py"]["cached_payload_json"])
                self.assertTrue(isinstance(repaired.get("nodes"), list) and len(repaired["nodes"]) > 0)

            # 2. Фильтр минифицированного/сгенерированного JS (manual `assets/index-old.js` индексируется!)
            nodes_js, _ = queries.get_all_graph_raw(pid_js)
            indexed_rels = {n["rel_path"] for n in nodes_js if n.get("node_type") == "File"}
            self.assertIn("frontend/assets/index-old.js", indexed_rels)
            self.assertIn("frontend/src/app.js", indexed_rels)
            self.assertNotIn("frontend/vendor.min.js", indexed_rels)
            self.assertNotIn("frontend/assets/index-BJw7nrt2.js", indexed_rels)
            self.assertNotIn("frontend/assets/licensed_bundle.js", indexed_rels)

            # 3. `prune_missing_projects()`: чистит все 7 таблиц для удалённого, пропускает excluded / PermissionError / offline drive
            prune_db = tmp / "prune.sqlite3"
            prune_repo, prune_queries = GraphRepository(prune_db), GraphQueryService(prune_db)

            def _mk_proj(name: str) -> tuple[Path, str]:
                pdir = tmp / name
                (pdir / "backend").mkdir(parents=True)
                (pdir / "lgraph.yaml").write_text(
                    "guardrails:\n"
                    '  - rule_id: "GR-SZ"\n    title: "Size"\n    severity: "blocker"\n    scope: "backend/**"\n'
                    '    predicate_type: "max_file_lines"\n    predicate_params:\n      max_lines: 350\n'
                    '    rationale_ru: "ok"\n    remediation_ru: "ok"\n',
                    encoding="utf-8",
                )
                (pdir / "backend" / "a.py").write_text("from backend.b import fb\ndef fa() -> int:\n    return fb()\n", encoding="utf-8")
                (pdir / "backend" / "b.py").write_text("def fb() -> int:\n    return 1\n", encoding="utf-8")
                pid_val = str(index_project_directory(pdir, prune_repo)["project_id"])
                prune_queries.save_architectural_note(pid_val, "py://backend/a.py", "Заметка проекта", "low")
                return pdir, pid_val

            p_gone, pid_gone = _mk_proj("p_gone")
            p_excl, pid_excl = _mk_proj("p_excl")
            p_perm, pid_perm = _mk_proj("p_perm")
            _p_alive, pid_alive = _mk_proj("p_alive")

            # Вставляем проект на отключённом локальном диске (несмонтированная буква тома)
            offline_letter = next((ch for ch in "ZYXWVUTSRQPONMLKJIHGFEDCBA" if not os.path.isdir(f"{ch}:\\")), "Q")
            pid_offline = "proj_offline_drive_0001"
            with closing(open_sqlite_connection(prune_db)) as conn:
                with conn:
                    conn.execute(
                        "INSERT INTO projects (project_id, root_path, name, index_revision) VALUES (?, ?, ?, 1)",
                        (pid_offline, f"{offline_letter}:\\offline_drive\\proj", "offline_proj"),
                    )

            shutil.rmtree(p_gone)
            shutil.rmtree(p_excl)

            real_lstat = os.lstat
            perm_norm = os.path.normcase(str(p_perm.resolve()))

            def _mock_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
                if os.path.normcase(os.path.abspath(str(path))) == perm_norm:
                    raise PermissionError(13, "Access denied", str(path))
                return real_lstat(path, *args, **kwargs)

            all_7_tables = ("nodes", "edges", "nodes_fts", "file_cache", "architectural_notes", "guardrail_rules", "projects")
            with closing(open_sqlite_connection(prune_db)) as conn:
                for tbl in all_7_tables:
                    pre_cnt = int(conn.execute(f"SELECT COUNT(*) AS c FROM {tbl} WHERE project_id = ?", (pid_gone,)).fetchone()["c"])
                    self.assertGreater(pre_cnt, 0, f"Pre-condition failed: table {tbl} has 0 rows for {pid_gone}")

            with mock.patch("backend.storage.maintenance.os.lstat", side_effect=_mock_lstat):
                pruned = prune_repo.prune_missing_projects(exclude_project_id=pid_excl)

            self.assertEqual(pruned, [pid_gone])
            with closing(open_sqlite_connection(prune_db)) as conn:
                for tbl in all_7_tables:
                    cnt = int(conn.execute(f"SELECT COUNT(*) AS c FROM {tbl} WHERE project_id = ?", (pid_gone,)).fetchone()["c"])
                    self.assertEqual(cnt, 0, f"Table {tbl} still contains rows for pruned {pid_gone}")
                kept_pids = {str(r["project_id"]) for r in conn.execute("SELECT project_id FROM projects").fetchall()}
            self.assertEqual(kept_pids, {pid_excl, pid_perm, pid_alive, pid_offline})

    def test_08_track_b_independent_auditor_v210_protocol(self) -> None:
        """Group 8 (Track B): 3 вердикта, запрет send_message, D7, раздельные лимиты (2/3/4) и маркер <USER_PLUGINS_DIR>."""
        plugin_json = PROJECT_ROOT / "antigravity-plugin" / "independent-auditor" / "plugin.json"
        skill_md = PROJECT_ROOT / "antigravity-plugin" / "independent-auditor" / "skills" / "independent-auditor" / "SKILL.md"

        meta = json.loads(plugin_json.read_text(encoding="utf-8"))
        self.assertEqual(meta.get("version"), "2.1.0")

        txt = skill_md.read_text(encoding="utf-8")
        for required_token in (
            "СОГЛАСОВАНО",
            "УСЛОВНО СОГЛАСОВАНО",
            "НЕ СОГЛАСОВАНО",
            "0 🔴 P0",
            "0 🟠 P1",
            "НЕ допускает сдачу",
            "send_message",
            "D7",
            "<USER_PLUGINS_DIR>/independent-auditor/skills/independent-auditor/references/stack_checklists.md",
        ):
            self.assertIn(required_token, txt, f"Missing required Track B token: {required_token}")

        # Раздельные лимиты раундов: Cold Plan Audit = 2, Cold Code Audit = 3, /goal = 4
        self.assertRegex(txt, r"Cold Plan Audit.*?\b2\b")
        self.assertRegex(txt, r"Cold Code Audit.*?\b3\b.*?\b4\b")
        # Явный запрет send_message
        self.assertRegex(txt.lower(), r"запрет[^.\n]*send_message|запрещено[^.\n]*send_message|никогда[^.\n]*send_message")


if __name__ == "__main__":
    unittest.main()
