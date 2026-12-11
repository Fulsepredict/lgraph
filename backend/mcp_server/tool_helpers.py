"""
Вспомогательные функции форматирования и разрешения запросов для MCP-инструментов Lgraph.

Почему вынесено в `tool_helpers.py`:
Отделение чистой логики поиска паспорта узла и фильтрации путей от деклараций `@mcp.tool`
делает `server.py` компактным (~200 строк) и позволяет тестировать обработчики изолированно.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from backend.analyzers.guardrail_engine.evaluator import (
    evaluate_project_guardrails,
    matches_focus_paths,
)
from backend.analyzers.impact_engine.diff_classifier import (
    GitWorkingTreeStatus,
    inspect_git_working_tree,
)
from backend.core.models import to_project_rel_path
from backend.mcp_server.compact_serializer import format_compact_inspect_json
from backend.storage.queries import GraphQueryService
from backend.storage.telemetry_store import compute_daily_git_task_key

_LINE_ANCHOR_RE = re.compile(r"^L\d+(?:-L?\d+)?$", re.IGNORECASE)
TELEMETRY_FTS_TOP_K: int = 5


def _build_contract_preflight_suffix(
    project_id: str,
    project_root: Path,
    queries: GraphQueryService,
    scoped_files: set[str] | None,
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    git_status: GitWorkingTreeStatus | None = None,
) -> str:
    """Форматирует информационный блок `CONTRACT PREFLIGHT` после основного вердикта правил."""
    from backend.analyzers.impact_engine.preflight import (
        format_preflight_markdown_block,
        run_contract_preflight,
    )

    preflight = run_contract_preflight(
        project_id,
        project_root,
        queries,
        target_rel_paths=scoped_files,
        nodes=nodes,
        edges=edges,
        git_status=git_status,
    )
    preflight_block = (format_preflight_markdown_block(preflight) or "").strip()
    return f"\n\n{preflight_block}" if preflight_block else ""


def execute_inspect_or_search(
    project_id: str,
    project_root: Path,
    queries: GraphQueryService,
    query_or_uri: str,
    max_depth: int = 2,
) -> str:
    """
    Разрешает URI, относительный/абсолютный путь файла (с опциональным `#символ`) в техпаспорт узла,
    либо выполняет полнотекстовый поиск `SQLite FTS5` по ключевым словам.
    """
    q = query_or_uri.strip()
    if not q:
        raise ValueError("Параметр `query_or_uri` не может быть пустым.")

    node = queries.get_node_by_uri(project_id, q) if "://" in q and not q.lower().startswith("file://") else None

    if node is None:
        anchor = ""
        if "#" in q:
            raw_anchor = q.rsplit("#", 1)[1].strip()
            if raw_anchor and not _LINE_ANCHOR_RE.match(raw_anchor):
                anchor = raw_anchor

        rel_candidate = to_project_rel_path(q, project_root)
        if rel_candidate:
            candidates = (
                [f"{sc}://{rel_candidate}#{anchor}" for sc in ("py", "ts", "js")]
                + [f"{sc}://{rel_candidate}" for sc in ("py", "ts", "js")]
                if anchor
                else [f"{sc}://{rel_candidate}" for sc in ("py", "ts", "js")]
            )
            for cand_u in candidates:
                node = queries.get_node_by_uri(project_id, cand_u)
                if node is not None:
                    break

    if node is not None:
        target_uri = str(node["uri"])
        all_nodes, all_edges = queries.get_all_graph_raw(project_id)
        children = [
            {
                "uri": n["uri"],
                "node_type": n["node_type"],
                "lines": f"{n['start_line']}-{n['end_line']}",
                "signature": n["signature"],
            }
            for n in all_nodes
            if n.get("parent_uri") == target_uri
        ]
        family_uris = {target_uri} | {str(c["uri"]) for c in children}
        bridges = [
            {
                "src_uri": e["src_uri"],
                "dst_uri": e["dst_uri"],
                "edge_type": e["edge_type"],
                "evidence": e.get("evidence", ""),
            }
            for e in all_edges
            if e.get("source_module") != "c4_rollup"
            and e.get("edge_type") in ("BRIDGES_TO", "USES_CONTRACT")
            and (str(e["src_uri"]) in family_uris or str(e["dst_uri"]) in family_uris)
        ]
        payload = {
            "mode": "exact_node_passport",
            "uri": target_uri,
            "node_type": node["node_type"],
            "name": node["name"],
            "rel_path": node["rel_path"],
            "lines": f"{node['start_line']}-{node['end_line']}",
            "risk_level": node["risk_level"],
            "pattern_tag": node["pattern_tag"],
            "signature": node["signature"],
            "summary_ru": node["summary_ru"],
            "children_symbols": children[:40],
            "cross_language_bridges": bridges[:25],
            "inbound_dependents": queries.traverse_neighbors_safe(project_id, target_uri, "inbound", max_depth=max_depth)[:25],
            "outbound_dependencies": queries.traverse_neighbors_safe(project_id, target_uri, "outbound", max_depth=max_depth)[:25],
        }
        try:
            queries.record_capsule_read(project_id, [target_uri], task_key=compute_daily_git_task_key(project_root))
        except Exception:
            pass
        return format_compact_inspect_json(payload)

    hits = queries.search_nodes(project_id, q, limit=15)
    compact_hits = [
        {
            "uri": h["uri"],
            "node_type": h["node_type"],
            "location": f"{h['rel_path']}:{h['start_line']}-{h['end_line']}" if h.get("rel_path") else h["uri"],
            "risk_level": h["risk_level"],
            "signature": h["signature"],
            "summary_ru": h["summary_ru"],
        }
        for h in hits
    ]
    try:
        top_hit_uris = [str(h["uri"]) for h in compact_hits[:TELEMETRY_FTS_TOP_K] if h.get("uri")]
        if top_hit_uris:
            queries.record_capsule_read(project_id, top_hit_uris, task_key=compute_daily_git_task_key(project_root))
    except Exception:
        pass
    fts_payload: dict[str, Any] = {
        "mode": "fts5_search",
        "query": q,
        "count": len(compact_hits),
        "results": compact_hits,
    }
    if not compact_hits:
        fts_payload["hint"] = (
            "Поиск FTS5 охватывает символы, константы (UPPER_CASE), пути и HTTP/IPC-роуты; "
            "для произвольных строк внутри тел функций используйте текстовый поиск по файлам."
        )
    return format_compact_inspect_json(fts_payload)


def execute_verify_guardrails_report(
    project_id: str,
    project_root: Path,
    queries: GraphQueryService,
    only_paths: list[str] | None,
    auto_reindexed: bool,
) -> str:
    """Формирует объяснимый отчёт о проверке правил с защитой от ложно-зелёного фильтра `only_paths`."""
    nodes, edges = queries.get_all_graph_raw(project_id)
    rules = queries.get_guardrail_rules(project_id)
    all_file_rels = [str(n["rel_path"]) for n in nodes if n.get("node_type") == "File" and n.get("rel_path")]

    scoped_set: set[str] | None = None
    matched_files_set: set[str] | None = None
    unmatched_raw: list[str] = []
    matched_count = len(all_file_rels)

    if only_paths:
        cleaned_inputs = [p.strip() for p in only_paths if p and p.strip()]
        if cleaned_inputs:
            scoped_set = set()
            for raw_p in cleaned_inputs:
                rel_p = to_project_rel_path(raw_p, project_root)
                if rel_p and any(matches_focus_paths(fp, {rel_p}) for fp in all_file_rels):
                    scoped_set.add(rel_p)
                else:
                    unmatched_raw.append(raw_p)
            matched_files_set = {fp for fp in all_file_rels if matches_focus_paths(fp, scoped_set)}
            matched_count = len(matched_files_set)
            if matched_count == 0:
                return (
                    f"⚠️ WARNING: NO FILES MATCHED FILTER `only_paths={cleaned_inputs}`.\n"
                    "Ни один проиндексированный исходный файл проекта не совпал с переданными путями. "
                    "Убедитесь, что путь принадлежит корню проекта и имеет поддерживаемое кодовое расширение (.py, .ts, .tsx, .js)."
                )

    git_st: GitWorkingTreeStatus | None = None
    if matched_files_set is not None:
        telemetry_edited = sorted(matched_files_set)
    else:
        # Один вызов `git status` питает и телеметрию, и `CONTRACT PREFLIGHT` ниже
        git_st = inspect_git_working_tree(project_root)
        telemetry_edited = sorted(set(git_st.changed_paths) & set(all_file_rels))

    if telemetry_edited:
        try:
            queries.record_capsule_edits_and_score(
                project_id, telemetry_edited, task_key=compute_daily_git_task_key(project_root)
            )
        except Exception:
            pass

    violations = evaluate_project_guardrails(
        project_root=project_root,
        nodes=nodes,
        edges=edges,
        configured_rules=rules,
        only_rel_paths=scoped_set,
    )
    sync_note = " (индекс автоматически синхронизирован с диском)" if auto_reindexed else ""
    unmatched_note = f"\n⚠️ Примечание: не найдены в индексе пути: {unmatched_raw}" if unmatched_raw else ""
    preflight_suffix = _build_contract_preflight_suffix(
        project_id, project_root, queries, matched_files_set, nodes, edges, git_status=git_st
    )

    if not violations:
        return (
            f"✅ ALL GUARDRAILS PASSED{sync_note}: Проверено файлов в фокусе: {matched_count}/{len(all_file_rels)}. "
            f"Нарушений архитектурных правил не обнаружено.{unmatched_note}{preflight_suffix}"
        )

    lines = [
        f"❌ GUARDRAIL VIOLATIONS FOUND ({len(violations)}) | Проверено файлов: {matched_count}/{len(all_file_rels)}{sync_note}:"
    ]
    if unmatched_note:
        lines.append(unmatched_note.strip())
    for v in violations:
        lines.append(
            f"\n- [{v.rule_id} | {v.severity.upper()}] {v.title}"
            f"\n  Файл/Узел: `{v.target_uri_or_path}` (строка {v.line_number}, область `{v.matched_scope}`)"
            f"\n  Факт: {v.evidence}"
            f"\n  Почему нарушено: {v.why_violated_ru}"
            f"\n  Как исправить: {v.how_to_fix_ru}"
        )
    return "\n".join(lines) + preflight_suffix
