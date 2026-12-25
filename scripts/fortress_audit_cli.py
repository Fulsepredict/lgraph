"""
Автономная CLI-точка входа `prod-fortress-auditor v2.1.0` (`scripts/fortress_audit_cli.py`).

Инвариант безопасности `P0-1`:
Строго ДО любых не-встроенных импортов (`argparse`, `json`, `pathlib`, `scripts.*`, `backend.*`)
очищает `sys.path` от `""`, `os.getcwd()`, `<LGRAPH_ROOT>/scripts` и всех путей из `PYTHONPATH`,
фиксируя `str(LGRAPH_ROOT)` на `sys.path[0]`, чтобы исключить hijack через чужой репозиторий.
"""

from __future__ import annotations

import os
import sys


def _bootstrap_isolated_sys_path() -> str:
    script_real = os.path.realpath(__file__)
    scripts_dir = os.path.dirname(script_real)
    lgraph_root = os.path.dirname(scripts_dir)
    lgraph_norm = os.path.normcase(os.path.abspath(lgraph_root))

    blocked_norms: set[str] = {
        os.path.normcase(os.path.abspath(os.getcwd())),
        os.path.normcase(os.path.abspath(scripts_dir)),
    }
    raw_py_path = os.environ.get("PYTHONPATH", "")
    if raw_py_path:
        for part in raw_py_path.split(os.pathsep):
            stripped = part.strip()
            if stripped:
                blocked_norms.add(os.path.normcase(os.path.abspath(stripped)))

    cleaned: list[str] = [lgraph_root]
    for entry in sys.path:
        if not entry or not entry.strip():
            continue
        norm_entry = os.path.normcase(os.path.abspath(entry))
        if norm_entry == lgraph_norm or norm_entry in blocked_norms:
            continue
        cleaned.append(entry)
    sys.path[:] = cleaned

    for pkg_name in ("scripts", "backend"):
        loaded = sys.modules.get(pkg_name)
        mod_file = getattr(loaded, "__file__", None) if loaded is not None else None
        if loaded is not None and (
            not mod_file or not os.path.normcase(os.path.abspath(mod_file)).startswith(lgraph_norm + os.sep)
        ):
            sys.modules.pop(pkg_name, None)

    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            reconf(encoding="utf-8", errors="replace")
    return lgraph_root


LGRAPH_ROOT = _bootstrap_isolated_sys_path()

import argparse  # noqa: E402
import json  # noqa: E402
from typing import Any  # noqa: E402

from scripts.fortress_audit.arbiter_hydrator import hydrate_compact_arbiter  # noqa: E402
from scripts.fortress_audit.catalog_loader import get_catalog_stats  # noqa: E402
from scripts.fortress_audit.evidence_gate import verify_full_audit_run  # noqa: E402
from scripts.fortress_audit.evidence_rules import verify_single_shard  # noqa: E402
from scripts.fortress_audit.inventory_scanner import run_inventory_scan  # noqa: E402
from scripts.fortress_audit.report_compiler import compile_fortress_reports  # noqa: E402
from scripts.fortress_audit.shard_hydrator import hydrate_compact_shards  # noqa: E402
from scripts.fortress_audit.static_security_scan import run_static_security_scan  # noqa: E402
from scripts.fortress_audit.vps_ingestor import ingest_vps_snapshot  # noqa: E402


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fortress_audit_cli.py",
        description="Детерминированный движок предпродового Трибунала prod-fortress-auditor v2.1.0",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_cat = sub.add_parser("catalog-stats", help="Статистика 10 шардов каталога (352 пункта)")
    p_cat.add_argument("--catalog-dir", default=None)

    p_scan = sub.add_parser("scan", help="Волна 0: инициализация run_dir и опись inventory.json")
    p_scan.add_argument("--project-root", required=True)
    p_scan.add_argument("--run-dir", required=True)

    p_sast = sub.add_parser("static-scan", help="Волна 0: оффлайновый SAST, поиск секретов и auto_facts.json")
    p_sast.add_argument("--project-root", required=True)
    p_sast.add_argument("--run-dir", required=True)
    p_sast.add_argument("--online-cve-audit", action="store_true", default=False)

    p_hshard = sub.add_parser("hydrate-shard", help="Волна 1: гидратация цитат шарда(ов) по ссылкам [file, start, end] + verify-shard")
    p_hshard.add_argument("--run-dir", required=True)
    p_hshard.add_argument("--compact-json", required=True)
    p_hshard.add_argument("--project-root", default=None)
    p_hshard.add_argument("--catalog-dir", default=None)

    p_harb = sub.add_parser("hydrate-arbiter", help="Волна 2Б: гидратация цитат arbiter_review.json + verify --require-tribunal")
    p_harb.add_argument("--run-dir", required=True)
    p_harb.add_argument("--compact-json", required=True)
    p_harb.add_argument("--project-root", default=None)
    p_harb.add_argument("--catalog-dir", default=None)

    p_vshard = sub.add_parser("verify-shard", help="Волна 1: 100% read-only проверка одного шарда")
    p_vshard.add_argument("--run-dir", required=True)
    p_vshard.add_argument("--shard-id", required=True)
    p_vshard.add_argument("--project-root", default=None)
    p_vshard.add_argument("--catalog-dir", default=None)

    p_verify = sub.add_parser("verify", help="Волна 2Б/3: сквозная проверка 352/352 и Трибунала")
    p_verify.add_argument("--run-dir", required=True)
    p_verify.add_argument("--project-root", default=None)
    p_verify.add_argument("--catalog-dir", default=None)
    p_verify.add_argument("--require-tribunal", action="store_true", default=False)
    p_verify.add_argument("--write-verdict", action="store_true", default=False)

    p_vps = sub.add_parser("ingest-vps", help="Фаза 4Б: приём серверного снимка vps_snapshot.json")
    p_vps.add_argument("--run-dir", required=True)
    p_vps.add_argument("--vps-json", required=True)
    p_vps.add_argument("--project-root", default=None)

    p_comp = sub.add_parser("compile", help="Волна 3 / Фаза 4Б: выпуск паспорта и полного реестра")
    p_comp.add_argument("--run-dir", required=True)
    p_comp.add_argument("--project-root", default=None)
    p_comp.add_argument("--catalog-dir", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    cmd = args.subcommand

    try:
        if cmd == "catalog-stats":
            _emit_json(get_catalog_stats(args.catalog_dir))
            return 0

        if cmd == "scan":
            inv = run_inventory_scan(args.project_root, args.run_dir)
            _emit_json({
                "ok": True,
                "project_root": inv["project_root"],
                "manifest_files": len(inv["repo_manifest_sha256"]),
                "http_endpoints_total": len(inv["http_endpoints"]),
                "http_endpoints_without_local_auth": inv["http_endpoints_without_local_auth"],
                "websocket_endpoints_total": len(inv.get("websocket_endpoints", [])),
                "telegram_handlers_total": len(inv["telegram_handlers"]),
                "component_flags": inv["component_flags"],
            })
            return 0

        if cmd == "static-scan":
            sast = run_static_security_scan(
                args.project_root, args.run_dir, online_cve_audit=bool(args.online_cve_audit)
            )
            _emit_json({
                "ok": True,
                "git_available": sast["git_available"],
                "committed_dotenv_count": len(sast["committed_dotenv_files"]),
                "local_gitignored_dotenv_count": len(sast.get("local_gitignored_dotenv_files", [])),
                "auto_facts_file": sast.get("auto_facts_file", "auto_facts.json"),
                "production_secrets_count": len(sast["production_secrets_found"]),
                "test_fixture_secrets_count": len(sast["test_fixture_secrets_found"]),
                "dangerous_sinks_count": len(sast["dangerous_sinks"]),
                "unpinned_dependencies_count": len(sast["unpinned_dependencies"]),
            })
            return 0

        if cmd == "hydrate-shard":
            res = hydrate_compact_shards(
                raw_run_dir=args.run_dir,
                raw_compact_path=args.compact_json,
                raw_project_root=args.project_root,
                catalog_dir=args.catalog_dir,
            )
            _emit_json(res)
            return 0 if res["ok"] else 2

        if cmd == "hydrate-arbiter":
            res = hydrate_compact_arbiter(
                raw_run_dir=args.run_dir,
                raw_compact_path=args.compact_json,
                raw_project_root=args.project_root,
                catalog_dir=args.catalog_dir,
            )
            _emit_json(res)
            return 0 if res["ok"] else 2

        if cmd == "verify-shard":
            res = verify_single_shard(
                raw_run_dir=args.run_dir,
                shard_id=args.shard_id,
                raw_project_root=args.project_root,
                catalog_dir=args.catalog_dir,
            )
            _emit_json(res)
            return 0 if res["ok"] else 2

        if cmd == "verify":
            res = verify_full_audit_run(
                raw_run_dir=args.run_dir,
                raw_project_root=args.project_root,
                catalog_dir=args.catalog_dir,
                require_tribunal=bool(args.require_tribunal),
                write_verdict=bool(args.write_verdict),
            )
            public_res = {k: v for k, v in res.items() if k != "effective_items"}
            _emit_json(public_res)
            return 0 if res["ok"] else 2

        if cmd == "ingest-vps":
            ov = ingest_vps_snapshot(
                raw_run_dir=args.run_dir,
                raw_vps_json_path=args.vps_json,
                raw_project_root=args.project_root,
            )
            statuses = [it["status"] for it in ov["items"].values()]
            _emit_json({
                "ok": True,
                "snapshot_sha256": ov["snapshot_sha256"],
                "rules_evaluated": len(ov["items"]),
                "pass_count": statuses.count("PASS"),
                "fail_count": statuses.count("FAIL"),
                "needs_vps_count": statuses.count("NEEDS_VPS"),
            })
            return 0

        if cmd == "compile":
            comp = compile_fortress_reports(
                raw_run_dir=args.run_dir,
                raw_project_root=args.project_root,
                catalog_dir=args.catalog_dir,
            )
            _emit_json(comp)
            return 0 if comp["ok"] else 2

        _emit_json({"ok": False, "error": f"Неизвестная подкоманда: {cmd}"})
        return 2
    except Exception as exc:
        _emit_json({"ok": False, "error": str(exc)})
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
