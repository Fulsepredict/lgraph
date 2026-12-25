"""
Детерминированный префлайт Волны 0 (`<run_dir>/auto_facts.json` `v2.1.0`, `0` токенов ИИ).

Собирает проверяемые факты с точными координатами `[file, start_line, end_line]` по конфигам и коду:
FastAPI docs/openapi/middleware, multi-stage Dockerfile, Docker Compose (включая `services.*.ports` без `127.0.0.1`),
Caddy/Nginx, lock-файлы и `code_risk_facts` (`async_blocking_calls`, `outbound_http_without_timeout`, `db_schema_risks`).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Any

try:
    import yaml as _yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    _yaml = None

from . import SCHEMA_VERSION, atomic_write_json_stdlib
from .code_risk_detectors import (
    collect_python_code_risk_facts,
    collect_sql_or_prisma_schema_risks,
)
from .models_and_paths import redact_fortress_secrets

_LOCKFILE_NAMES: frozenset[str] = frozenset(
    {
        "uv.lock", "poetry.lock", "pipfile.lock", "requirements.lock",
        "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "bun.lock",
    }
)
_PROXY_DIRECTIVES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hsts", re.compile(r"(?i)\bStrict-Transport-Security\b")),
    ("nosniff", re.compile(r"(?i)\bX-Content-Type-Options\b[^\n]*\bnosniff\b")),
    ("csp", re.compile(r"(?i)\bContent-Security-Policy\b")),
    ("frame_ancestors", re.compile(r"(?i)\bframe-ancestors\b")),
    ("x_frame_options", re.compile(r"(?i)\bX-Frame-Options\b")),
    ("referrer_policy", re.compile(r"(?i)\bReferrer-Policy\b")),
    ("x_robots_tag", re.compile(r"(?i)\bX-Robots-Tag\b")),
    ("compression", re.compile(r"(?i)(?:^\s*encode\s+(?:zstd|gzip|br)\b|\bgzip\s+on\s*;)")),
)
_COMPOSE_CHECKS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("log_rotation_max_size", re.compile(r"(?i)\bmax-size\s*:")),
    ("memory_limits", re.compile(r"(?i)(?:\bmem_limit\s*:|\bmemory\s*:|--maxmemory\b)")),
    ("docker_sock_mount", re.compile(r"/(?:var/)?run/docker\.sock\b")),
    ("healthcheck", re.compile(r"(?i)^\s*healthcheck\s*:")),
)
_DOCKER_FROM_RE = re.compile(r"(?i)^FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?")
_DOCKER_USER_RE = re.compile(r"(?i)^USER\s+(.+)$")
_DOCKER_HEALTHCHECK_RE = re.compile(r"(?i)^HEALTHCHECK\s+(.+)$")
_SAFE_LOOPBACK_PORT_PREFIX_RE = re.compile(r"^(?:127\.\d+\.\d+\.\d+|\[::1\]|::1|localhost|\$\{[^}]*127\.0\.0\.1[^}]*\}):")


def _bounded_ref(rel_posix: str, start_line: int, end_line: int, total_lines: int) -> list[Any]:
    s_ln = max(1, min(start_line, max(1, total_lines)))
    e_ln = max(s_ln, min(end_line, max(1, total_lines), s_ln + 25))
    return [rel_posix, s_ln, e_ln]


def _find_line_refs(rel_posix: str, lines: list[str], pattern: re.Pattern[str], limit: int = 4) -> list[list[Any]]:
    hits: list[list[Any]] = []
    total = len(lines)
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if pattern.search(raw_line):
            hits.append(_bounded_ref(rel_posix, max(1, idx - 1), min(total, idx + 1), total))
            if len(hits) >= limit:
                break
    return hits


def _find_exposed_compose_port_refs(rel_posix: str, text: str, lines: list[str]) -> list[list[Any]]:
    """Находит публикации `services.*.ports` без привязки к `127.0.0.1` / `::1` (не затрагивая `user: '1000:1000'`)."""
    bad_port_tokens: list[str] = []
    if _yaml is not None:
        try:
            doc = _yaml.safe_load(text)
        except Exception:
            doc = None
        services = doc.get("services") if isinstance(doc, dict) else None
        if isinstance(services, dict):
            for svc_cfg in services.values():
                ports = svc_cfg.get("ports") if isinstance(svc_cfg, dict) else None
                if not isinstance(ports, list):
                    continue
                for p_entry in ports:
                    if isinstance(p_entry, str):
                        ps = p_entry.strip()
                        if ":" in ps and not _SAFE_LOOPBACK_PORT_PREFIX_RE.match(ps):
                            bad_port_tokens.append(ps)
                    elif isinstance(p_entry, dict) and p_entry.get("published") is not None:
                        hip = str(p_entry.get("host_ip") or "").strip()
                        if hip not in {"127.0.0.1", "::1", "localhost"} and "127.0.0.1" not in hip:
                            bad_port_tokens.append(str(p_entry.get("published")))
    else:
        in_ports_indent: int | None = None
        for raw_ln in lines:
            clean = raw_ln.split("#", 1)[0].rstrip()
            if not clean.strip():
                continue
            indent = len(clean) - len(clean.lstrip(" "))
            st = clean.strip()
            if re.match(r"^ports\s*:\s*$", st):
                in_ports_indent = indent
                continue
            if in_ports_indent is not None:
                if indent <= in_ports_indent and not st.startswith("-"):
                    in_ports_indent = None
                elif st.startswith("-"):
                    ps = st[1:].strip().strip("'\"")
                    if ":" in ps and not _SAFE_LOOPBACK_PORT_PREFIX_RE.match(ps):
                        bad_port_tokens.append(ps)

    if not bad_port_tokens:
        return []
    refs: list[list[Any]] = []
    total = len(lines)
    for tok in bad_port_tokens[:4]:
        ln_no = next((i for i, ln in enumerate(lines, 1) if tok in ln and not ln.lstrip().startswith("#")), 1)
        refs.append(_bounded_ref(rel_posix, max(1, ln_no - 1), min(total, ln_no + 1), total))
    return refs


def _scan_python_fastapi_facts(
    rel_posix: str, source: str, total_lines: int, fastapi_apps: list[dict[str, Any]], middlewares: list[dict[str, Any]]
) -> None:
    if "FastAPI" not in source and "add_middleware" not in source:
        return
    try:
        tree = ast.parse(source, filename=rel_posix)
    except (SyntaxError, ValueError, RecursionError):
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func_name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
        if func_name == "FastAPI" and len(fastapi_apps) < 8:
            kw_map: dict[str, str] = {}
            for kw in node.keywords:
                if kw.arg in {"docs_url", "redoc_url", "openapi_url"}:
                    raw_repr = ast.unparse(kw.value) if hasattr(ast, "unparse") else type(kw.value).__name__
                    kw_map[kw.arg] = redact_fortress_secrets(raw_repr[:120])[0]
            fastapi_apps.append({
                "ref": _bounded_ref(rel_posix, node.lineno, end_ln, total_lines),
                "configured_kwargs": kw_map,
                "openapi_url_explicit": "openapi_url" in kw_map,
                "docs_url_explicit": "docs_url" in kw_map,
                "redoc_url_explicit": "redoc_url" in kw_map,
            })
        elif func_name == "add_middleware" and node.args and len(middlewares) < 24:
            mw_expr = ast.unparse(node.args[0]) if hasattr(ast, "unparse") else "middleware"
            middlewares.append({"middleware": redact_fortress_secrets(mw_expr[:80])[0], "ref": _bounded_ref(rel_posix, node.lineno, end_ln, total_lines)})


def _scan_dockerfile_facts(rel_posix: str, lines: list[str]) -> dict[str, Any]:
    user_refs, health_refs = [], []
    stage_state: dict[str, tuple[bool, str, bool]] = {}
    current_alias: str | None = None
    current_non_root, last_user_val, current_healthcheck = False, "", False
    logical_lines: list[tuple[int, str]] = []
    acc, start_idx = "", 1
    for idx, raw_line in enumerate(lines, start=1):
        st = raw_line.strip()
        if not st or st.startswith("#"):
            continue
        if not acc:
            start_idx = idx
        if st.endswith("\\"):
            acc += st[:-1] + " "
        else:
            logical_lines.append((start_idx, (acc + st).strip()))
            acc = ""
    if acc:
        logical_lines.append((start_idx, acc.strip()))

    total = len(lines)
    for idx, stripped in logical_lines:
        if m_from := _DOCKER_FROM_RE.match(stripped):
            if current_alias:
                stage_state[current_alias] = (current_non_root, last_user_val, current_healthcheck)
            base_key = m_from.group(1).strip().lower()
            current_non_root, last_user_val, current_healthcheck = stage_state.get(base_key, (False, "", False))
            current_alias = m_from.group(2).strip().lower() if m_from.group(2) else None
        elif m_user := _DOCKER_USER_RE.match(stripped):
            val = m_user.group(1).strip()
            last_user_val = redact_fortress_secrets(val[:40])[0]
            current_non_root = val.split(":", 1)[0].strip().lower() not in {"root", "0", ""}
            user_refs.append(_bounded_ref(rel_posix, idx, min(total, idx + 1), total))
            if current_alias:
                stage_state[current_alias] = (current_non_root, last_user_val, current_healthcheck)
        elif m_hc := _DOCKER_HEALTHCHECK_RE.match(stripped):
            if m_hc.group(1).strip().split(None, 1)[0].upper() == "NONE":
                current_healthcheck = False
            else:
                current_healthcheck = True
                health_refs.append(_bounded_ref(rel_posix, idx, min(total, idx + 1), total))
            if current_alias:
                stage_state[current_alias] = (current_non_root, last_user_val, current_healthcheck)
    return {
        "file": rel_posix, "has_user_directive": bool(user_refs), "effective_non_root_user": current_non_root,
        "last_user": last_user_val, "user_refs": user_refs[:3], "has_healthcheck": current_healthcheck, "healthcheck_refs": health_refs[:3],
    }


def write_auto_preflight_facts(
    run_dir: Path, scanned_text_files: list[tuple[str, str]], all_rel_paths: set[str]
) -> dict[str, Any]:
    """Формирует и атомарно записывает `<run_dir>/auto_facts.json` по уже прочитанным текстовым файлам Волны 0."""
    fastapi_apps, middlewares, dockerfiles, compose_files, proxy_configs = [], [], [], [], []
    async_blocking, http_no_timeout, db_risks = [], [], []

    for rel_posix, text in scanned_text_files:
        fname_low = Path(rel_posix).name.lower()
        lines = text.splitlines()
        total_lines = len(lines)
        if total_lines == 0:
            continue
        if fname_low.endswith(".py"):
            _scan_python_fastapi_facts(rel_posix, text, total_lines, fastapi_apps, middlewares)
            collect_python_code_risk_facts(rel_posix, text, total_lines, async_blocking, http_no_timeout, db_risks)
        elif fname_low.endswith((".sql", "schema.prisma")):
            collect_sql_or_prisma_schema_risks(rel_posix, lines, db_risks)

        if fname_low == "dockerfile" or fname_low.startswith("dockerfile."):
            dockerfiles.append(_scan_dockerfile_facts(rel_posix, lines))
        elif fname_low.startswith("docker-compose") and fname_low.endswith((".yml", ".yaml")):
            checks_out = {label: _find_line_refs(rel_posix, lines, rx) for label, rx in _COMPOSE_CHECKS}
            checks_out["exposed_ports_without_loopback"] = _find_exposed_compose_port_refs(rel_posix, text, lines)
            compose_files.append({
                "file": rel_posix,
                "present_features": {k: bool(v) for k, v in checks_out.items()},
                "refs": {k: v for k, v in checks_out.items() if v},
            })
        elif fname_low == "caddyfile" or fname_low.startswith(("caddyfile.", "nginx")) or fname_low.endswith(".caddy"):
            p_out = {label: _find_line_refs(rel_posix, lines, rx) for label, rx in _PROXY_DIRECTIVES}
            proxy_configs.append({
                "file": rel_posix, "head_ref": _bounded_ref(rel_posix, 1, min(total_lines, 15), total_lines),
                "directives_present": {k: bool(v) for k, v in p_out.items()}, "refs": {k: v for k, v in p_out.items() if v},
            })

    lockfiles = sorted(p for p in all_rel_paths if Path(p).name.lower() in _LOCKFILE_NAMES)
    lower_to_rel = {Path(p).name.lower(): p for p in sorted(all_rel_paths)}
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "fastapi_apps": fastapi_apps,
        "middlewares_detected": middlewares,
        "dockerfiles": dockerfiles[:8],
        "compose_files": compose_files[:8],
        "reverse_proxy_configs": proxy_configs[:8],
        "code_risk_facts": {
            "async_blocking_calls": async_blocking[:20],
            "outbound_http_without_timeout": http_no_timeout[:20],
            "db_schema_risks": db_risks[:20],
        },
        "project_artifacts": {
            "lockfiles": lockfiles,
            "has_dockerignore": ".dockerignore" in lower_to_rel,
            "has_robots_txt": any(p.lower().endswith("robots.txt") for p in all_rel_paths),
            "has_sitemap_xml": any(p.lower().endswith("sitemap.xml") for p in all_rel_paths),
            "ops_or_runbook_docs": sorted(
                p for p in all_rel_paths if ("ops_docs/" in p.lower() or "runbook" in p.lower() or Path(p).name.lower() == "security.md")
            )[:16],
        },
    }
    atomic_write_json_stdlib(run_dir / "auto_facts.json", payload)
    return payload
