"""
Оффлайновый SAST, Secret & Dependency сканер Волны 0 (`static_security_scan.json` `v2.1.0`).
Строго `0` сети по умолчанию (`--online-cve-audit` opt-in), AST-проверка тайминг-сравнений и `random.*` для секретов.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from backend.core.config import MAX_SOURCE_FILE_BYTES, validate_safe_project_root

from . import SCHEMA_VERSION, atomic_write_json_stdlib
from .auto_preflight import write_auto_preflight_facts
from .code_risk_detectors import scan_python_sast_ast_sinks
from .models_and_paths import (
    init_safe_run_dir,
    is_likely_binary_file,
    is_test_or_fixture_path,
    iter_safe_repo_files,
    redact_fortress_secrets,
)
from .repo_manifest import list_safe_git_repo_state

MAX_SCAN_LINE_CHARS: int = 4096
_SAFE_DOTENV_NAMES: frozenset[str] = frozenset(
    {".env.example", ".env.sample", ".env.template", ".env.dist", ".env.schema", ".env.defaults"}
)
_DANGEROUS_SINK_PATTERNS: tuple[tuple[str, re.Pattern[str], frozenset[str]], ...] = (
    ("eval_or_exec", re.compile(r"\b(?:eval|exec)\s*\("), frozenset({".py", ".js", ".ts", ".mjs", ".cjs"})),
    ("shell_execution", re.compile(r"\b(?:os\.system\s*\(|subprocess\.[A-Za-z_]+\s*\([^#\n]*shell\s*=\s*True)"), frozenset({".py"})),
    ("unsafe_deserialization", re.compile(r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.load\s*\((?![^)\n]*SafeLoader))"), frozenset({".py"})),
    ("raw_sql_interpolation", re.compile(r"""(?i)(?:\b(?:execute|executemany|fetch|fetchrow|fetchval|raw|text)\s*\(\s*f['"]+\s*(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b|\bf['"]+\s*(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"]*\{)"""), frozenset({".py"})),
    ("dom_xss_sink", re.compile(r"\b(?:dangerouslySetInnerHTML|innerHTML\s*=|v-html\s*=)"), frozenset({".tsx", ".jsx", ".ts", ".js", ".vue", ".html"})),
    ("telegram_initdata_unsafe", re.compile(r"\binitDataUnsafe\b"), frozenset({".tsx", ".jsx", ".ts", ".js", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".py"})),
    ("tls_verify_disabled", re.compile(r"\b(?:verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['\"]?0)"), frozenset({".py", ".js", ".ts", ".env", ".yml", ".yaml"})),
)
_CORS_WILDCARD_RE = re.compile(r"""(?:allow_origins\s*=\s*[\[(][^\])]*['"]\*['"]|origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"\s,:]+['"]?\*)""")
_CORS_CREDS_RE = re.compile(r"""(?:allow_credentials\s*=\s*True|\bcredentials\s*:\s*true\b|Access-Control-Allow-Credentials['"\s,:]+['"]?true\b)""")
_MULTIWORKER_RE = re.compile(r"""(?:(?:--workers|-w)(?:=|\s+|['"]\s*,\s*['"])|\bworkers\s*=\s*|\bWEB_CONCURRENCY\s*[:=]\s*['"]?)([2-9]|\d{2,})\b""")
_BOT_POLLING_RE = re.compile(r"""\b(?:start_polling|run_polling|infinity_polling|bot\.polling)\s*\(""")
_REQ_PIN_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*==\s*[^\s#;]+")
_FROM_IMAGE_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)(?:\s+AS\s+([A-Za-z0-9_.\-]+))?", re.IGNORECASE)


def _is_real_dotenv_filename(fname: str) -> bool:
    low = fname.lower()
    if low in _SAFE_DOTENV_NAMES or low.endswith((".example", ".sample", ".template", ".dist", ".schema", ".defaults")):
        return False
    return low == ".env" or (low.startswith(".env.") and low != ".env.test")


def _classify_secret_kind(raw_slice: str) -> str:
    if "PRIVATE KEY" in raw_slice:
        return "private_key"
    if "://" in raw_slice and "@" in raw_slice:
        return "uri_credentials"
    if re.search(r"\b(?:\d{8,11}:[A-Za-z0-9_\-]{32,}|sk-[A-Za-z0-9_\-]{20,}|sk_live_|AKIA[0-9A-Z]{16}|gh[pousr]_)", raw_slice):
        return "api_or_bot_token"
    return "hardcoded_secret"


def _scan_unpinned_in_file(rel_posix: str, fname_low: str, text: str, out: list[dict[str, Any]]) -> None:
    if fname_low.startswith("requirements") and fname_low.endswith(".txt"):
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith(("-", "git+", "http://", "https://", ".")):
                continue
            if not _REQ_PIN_RE.match(stripped) and "@ sha256:" not in stripped:
                out.append({"file": rel_posix, "line": idx, "entry": redact_fortress_secrets(stripped[:160])[0]})
    elif fname_low == "package.json":
        try:
            pkg = json.loads(text)
        except json.JSONDecodeError:
            return
        deps = pkg.get("dependencies") if isinstance(pkg, dict) else None
        if isinstance(deps, dict):
            lines = text.splitlines()
            for dep_name, ver in deps.items():
                if isinstance(ver, str) and (ver.strip() in {"*", "latest"} or ver.strip().startswith((">", "^", "~"))):
                    line_no = next((i for i, ln in enumerate(lines, 1) if f'"{dep_name}"' in ln), 1)
                    out.append({"file": rel_posix, "line": line_no, "entry": f"{dep_name}: {ver.strip()[:60]}"})
    elif fname_low.startswith("dockerfile"):
        stages: set[str] = set()
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            m = _FROM_IMAGE_RE.match(raw_line)
            if not m:
                continue
            image, alias = m.group(1), m.group(2)
            if image.lower() != "scratch" and image not in stages:
                if "@sha256:" not in image and (":" not in image or image.lower().endswith(":latest")):
                    out.append({"file": rel_posix, "line": idx, "entry": f"FROM {redact_fortress_secrets(image[:120])[0]}"})
            if alias:
                stages.add(alias)


def _is_comment_line(stripped: str, suffix: str) -> bool:
    if suffix in {".py", ".sh", ".yml", ".yaml", ".toml"} or not suffix:
        return stripped.startswith("#")
    if suffix in {".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"}:
        return stripped.startswith(("//", "/*", "*"))
    return False


def run_static_security_scan(
    raw_project_root: str | Path,
    raw_run_dir: str | Path,
    online_cve_audit: bool = False,
) -> dict[str, Any]:
    """Выполняет оффлайновый SAST/Secret/Dependency скан и пишет `static_security_scan.json` + `auto_facts.json`."""
    project_root = validate_safe_project_root(raw_project_root)
    run_dir = init_safe_run_dir(raw_run_dir, project_root)
    git_available, git_tracked_set, git_audited_files = list_safe_git_repo_state(project_root, excluded_run_dir=run_dir)
    all_walked_files = iter_safe_repo_files(project_root, excluded_run_dir=run_dir)

    committed_dotenv, unignored_dotenv, local_gitignored_dotenv = [], [], []
    if git_available:
        audited_rel_set = {rel for rel, _ in git_audited_files}
        for rel in sorted(git_tracked_set):
            if _is_real_dotenv_filename(Path(rel).name):
                committed_dotenv.append(rel)
        for rel_a in sorted(audited_rel_set - git_tracked_set):
            if _is_real_dotenv_filename(Path(rel_a).name) and not is_test_or_fixture_path(rel_a):
                unignored_dotenv.append(rel_a)
        for rel_w, fpath_w in all_walked_files:
            if rel_w not in audited_rel_set and _is_real_dotenv_filename(fpath_w.name) and not is_test_or_fixture_path(rel_w):
                local_gitignored_dotenv.append(rel_w)
        scan_files = git_audited_files
    else:
        scan_files = all_walked_files

    prod_secrets, fixture_secrets, dangerous_sinks, unpinned_deps = [], [], [], []
    multiworker_hits: list[tuple[str, int, str]] = []
    polling_hits: list[tuple[str, int, str]] = []
    preflight_text_files: list[tuple[str, str]] = []
    preflight_rel_paths = {rel for rel, _ in scan_files if not is_test_or_fixture_path(rel)}

    for rel_posix, fpath in scan_files:
        is_fixture = is_test_or_fixture_path(rel_posix)
        if not git_available and _is_real_dotenv_filename(fpath.name) and not is_fixture:
            committed_dotenv.append(rel_posix)
        try:
            if fpath.stat().st_size > MAX_SOURCE_FILE_BYTES:
                continue
            raw_bytes = fpath.read_bytes()
        except OSError:
            continue
        if is_likely_binary_file(fpath, raw_bytes):
            continue
        text = raw_bytes.decode("utf-8", errors="replace")
        if not is_fixture:
            preflight_text_files.append((rel_posix, text))
        fname_low, suffix_low = fpath.name.lower(), fpath.suffix.lower()

        _scan_unpinned_in_file(rel_posix, fname_low, text, unpinned_deps)
        lines = text.splitlines()
        non_comment_lines: list[tuple[int, str]] = []

        for line_no, raw_line in enumerate(lines, start=1):
            bounded = raw_line[:MAX_SCAN_LINE_CHARS]
            redacted_line, found_secret = redact_fortress_secrets(bounded)
            if found_secret:
                entry = {"file": rel_posix, "line": line_no, "kind": _classify_secret_kind(bounded), "snippet_redacted": redacted_line.strip()[:240]}
                (fixture_secrets if is_fixture else prod_secrets).append(entry)

            stripped = bounded.strip()
            if not stripped or _is_comment_line(stripped, suffix_low) or is_fixture:
                continue
            non_comment_lines.append((line_no, redacted_line))
            if _MULTIWORKER_RE.search(bounded):
                multiworker_hits.append((rel_posix, line_no, redacted_line.strip()[:240]))
            if suffix_low == ".py" and _BOT_POLLING_RE.search(bounded):
                polling_hits.append((rel_posix, line_no, redacted_line.strip()[:240]))
            eff_ext = ".env" if fname_low.startswith(".env") else suffix_low
            for sink_kind, sink_rx, exts in _DANGEROUS_SINK_PATTERNS:
                if eff_ext in exts and sink_rx.search(bounded):
                    dangerous_sinks.append({"kind": sink_kind, "file": rel_posix, "line": line_no, "snippet_redacted": redacted_line.strip()[:240]})

        if not is_fixture and suffix_low == ".py":
            scan_python_sast_ast_sinks(rel_posix, text, lines, dangerous_sinks)

        if not is_fixture and suffix_low in {".py", ".js", ".ts", ".mjs", ".cjs"} and non_comment_lines:
            joined_code = "\n".join(ln for _, ln in non_comment_lines)
            if _CORS_WILDCARD_RE.search(joined_code) and _CORS_CREDS_RE.search(joined_code):
                cors_ln, cors_snip = next(
                    ((ln_no, ln_txt.strip()[:240]) for ln_no, ln_txt in non_comment_lines if _CORS_WILDCARD_RE.search(ln_txt)),
                    (non_comment_lines[0][0], non_comment_lines[0][1].strip()[:240]),
                )
                dangerous_sinks.append({"kind": "wildcard_cors_with_credentials", "file": rel_posix, "line": cors_ln, "snippet_redacted": cors_snip})

    if multiworker_hits and polling_hits:
        mw_file, mw_line, mw_snip = multiworker_hits[0]
        pl_file, pl_line, _ = polling_hits[0]
        dangerous_sinks.append({"kind": "multiworker_bot_polling", "file": mw_file, "line": mw_line, "snippet_redacted": f"{mw_snip} [conflict with polling at {pl_file}:{pl_line}]"[:240]})

    write_auto_preflight_facts(run_dir, preflight_text_files, preflight_rel_paths)
    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "git_available": git_available,
        "online_cve_audit_enabled": bool(online_cve_audit),
        "committed_dotenv_files": sorted(dict.fromkeys([*committed_dotenv, *unignored_dotenv])),
        "unignored_dotenv_files": sorted(dict.fromkeys(unignored_dotenv)),
        "local_gitignored_dotenv_files": sorted(dict.fromkeys(local_gitignored_dotenv)),
        "auto_facts_file": "auto_facts.json",
        "production_secrets_found": prod_secrets,
        "test_fixture_secrets_found": fixture_secrets,
        "dangerous_sinks": dangerous_sinks,
        "unpinned_dependencies": unpinned_deps,
    }
    atomic_write_json_stdlib(run_dir / "static_security_scan.json", payload)
    return payload
