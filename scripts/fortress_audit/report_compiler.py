"""
Компилятор двойного отчёта Волны 3 / Фазы 4Б (`report_compiler.py`):
запускает `verify(..., require_tribunal=True, write_verdict=True)` в режиме fail-closed при `gate_errors > 0`
и атомарно записывает `owner_control_passport.md` + `full_audit_registry.md`.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from backend.core.config import is_reparse_or_symlink

from . import SCHEMA_VERSION
from .catalog_loader import load_full_catalog
from .evidence_gate import verify_full_audit_run
from .models_and_paths import open_existing_run_dir, read_safe_json_artifact
from .report_renderers import render_full_audit_registry_md, render_owner_control_passport_md


def _atomic_write_markdown(target: Path, content: str) -> None:
    if os.path.lexists(target) and is_reparse_or_symlink(target):
        raise ValueError(f"Отклонено по безопасности: файл отчёта является симлинком/Junction ({target}).")
    if is_reparse_or_symlink(target.parent):
        raise ValueError(f"Отклонено по безопасности: каталог отчёта является симлинком/Junction ({target.parent}).")

    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fh = None
    try:
        fh = open(tmp_path, "w", encoding="utf-8", newline="\n")
        fh.write(content)
        if not content.endswith("\n"):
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


def compile_fortress_reports(
    raw_run_dir: str | Path,
    raw_project_root: str | Path | None = None,
    catalog_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Верифицирует Трибунал, записывает `gate_verdict.json` и компилирует оба Markdown-отчёта."""
    run_dir, _ = open_existing_run_dir(raw_run_dir, raw_project_root)
    verdict_data = verify_full_audit_run(
        raw_run_dir=run_dir,
        raw_project_root=raw_project_root,
        catalog_dir=catalog_dir,
        require_tribunal=True,
        write_verdict=True,
    )
    if not verdict_data["ok"] or verdict_data["gate_errors"] > 0:
        return {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "verdict": verdict_data["verdict"],
            "gate_errors": verdict_data["gate_errors"],
            "errors": verdict_data["errors"],
        }

    catalog = load_full_catalog(catalog_dir)
    inventory = read_safe_json_artifact(run_dir / "inventory.json")
    static_scan = read_safe_json_artifact(run_dir / "static_security_scan.json")
    sandbox_path = run_dir / "sandbox_results.json"
    sandbox_data = read_safe_json_artifact(sandbox_path) if os.path.lexists(sandbox_path) else {}

    passport_md = render_owner_control_passport_md(
        verdict_data=verdict_data,
        catalog=catalog,
        inventory=inventory,
        static_scan=static_scan,
        sandbox_data=sandbox_data,
    )
    registry_md = render_full_audit_registry_md(
        verdict_data=verdict_data,
        catalog=catalog,
    )

    passport_path = run_dir / "owner_control_passport.md"
    registry_path = run_dir / "full_audit_registry.md"
    _atomic_write_markdown(passport_path, passport_md)
    _atomic_write_markdown(registry_path, registry_md)

    return {
        "schema_version": SCHEMA_VERSION,
        "ok": True,
        "verdict": verdict_data["verdict"],
        "gate_errors": 0,
        "counts": verdict_data["counts"],
        "gates": verdict_data["gates"],
        "vps_overrides_applied": verdict_data["vps_overrides_applied"],
        "gate_verdict_path": str(run_dir / "gate_verdict.json"),
        "owner_control_passport_path": str(passport_path),
        "full_audit_registry_path": str(registry_path),
    }
