"""
Безопасный рендеринг двойного Markdown-отчёта `prod-fortress-auditor` (`v2.1.0`):
`owner_control_passport.md` и `full_audit_registry.md` (`352/352`).
Защита от разрыва разметки и утечек: динамический code-fence `>= 4`, экранирование `|`,
`sanitize_untrusted_doc_tags`, сводка SAST/`quality_signals` и финальный проход `redact_fortress_secrets`.
"""

from __future__ import annotations

import re
from typing import Any

from backend.core.models import sanitize_untrusted_doc_tags

from . import (
    BLOCKING_MEDIUM_CONTOURS,
    FORTRESS_AUDITOR_VERSION,
    SHARD_IDS,
    VERDICT_FORTRESS_CERTIFIED,
    VERDICT_RELEASE_BLOCKED,
    VERDICT_REPO_READY_PENDING_VPS,
)
from .models_and_paths import redact_fortress_secrets

_BACKTICK_RUN_RE = re.compile(r"`+")
_VERDICT_BADGE: dict[str, str] = {
    VERDICT_RELEASE_BLOCKED: "🚫 RELEASE_BLOCKED",
    VERDICT_REPO_READY_PENDING_VPS: "🟡 REPO_READY_PENDING_VPS",
    VERDICT_FORTRESS_CERTIFIED: "✅ FORTRESS_CERTIFIED",
}


def make_dynamic_code_fence(code_text: str, lang: str = "text") -> str:
    """Строит ограждение длиной `max_backticks + 1` (минимум 4 обратные кавычки)."""
    clean_body = sanitize_untrusted_doc_tags(redact_fortress_secrets(code_text)[0]).rstrip("\r\n")
    max_ticks = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(clean_body)), default=0)
    fence = "`" * max(4, max_ticks + 1)
    return f"{fence}{lang}\n{clean_body}\n{fence}"


def escape_md_cell(raw_text: Any) -> str:
    """Очищает ячейку Markdown-таблицы от тегов инъекций, переводов строк, обратных кавычек и `|`."""
    text = sanitize_untrusted_doc_tags(redact_fortress_secrets(str(raw_text or ""))[0])
    single_line = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    return single_line.replace("\\", "\\\\").replace("`", "'").replace("|", "\\|")


def _format_evidence_summary(item: dict[str, Any]) -> str:
    vps_fact = item.get("vps_fact")
    parts: list[str] = []
    if isinstance(vps_fact, dict):
        parts.append(f"VPS[{vps_fact.get('section', '')}]: {vps_fact.get('summary', '')}")
    for ev in item.get("evidence") or item.get("na_override_evidence") or []:
        if not isinstance(ev, dict):
            continue
        if ev.get("kind") == "missing_artifact":
            parts.append(f"missing:{','.join(str(p) for p in ev.get('expected_paths', []))}")
        else:
            parts.append(f"{ev.get('file', '?')}:{ev.get('start_line', '?')}-{ev.get('end_line', '?')}")
    if not parts and item.get("status") == "NA":
        return str(item.get("na_reason_ru") or "Неприменимо по стеку проекта")
    if not parts and item.get("status") == "NEEDS_VPS":
        return "Ожидает снимка живой Linux VPS (vps_snapshot.json)"
    return "; ".join(parts)


def render_owner_control_passport_md(
    verdict_data: dict[str, Any],
    catalog: dict[str, Any],
    inventory: dict[str, Any],
    static_scan: dict[str, Any],
    sandbox_data: dict[str, Any],
) -> str:
    """Формирует `owner_control_passport.md` — управленческий паспорт релиза и список блокеров."""
    verdict = str(verdict_data.get("verdict", VERDICT_RELEASE_BLOCKED))
    badge = _VERDICT_BADGE.get(verdict, verdict)
    counts = verdict_data.get("counts", {})
    gates: dict[str, dict[str, Any]] = verdict_data.get("gates", {})
    effective_items: dict[str, dict[str, Any]] = verdict_data.get("effective_items", {})
    cat_items: dict[str, dict[str, Any]] = catalog["items_by_id"]

    lines: list[str] = [
        f"# Паспорт предпродового контроля (`prod-fortress-auditor v{FORTRESS_AUDITOR_VERSION}`)",
        "",
        f"## Итоговый вердикт Release Gate: **{badge}**",
        "",
        "| Показатель | Значение |",
        "| :--- | :--- |",
        f"| Проверено пунктов каталога | `{counts.get('checked_count', 0)} / {counts.get('total_catalog_items', 352)}` |",
        f"| Подтверждено (`PASS`) | `{counts.get('pass_count', 0)}` |",
        f"| Неприменимо (`NA`) | `{counts.get('na_count', 0)}` |",
        f"| Ожидает живой VPS (`NEEDS_VPS`) | `{counts.get('needs_vps_count', 0)}` |",
        f"| Блокеры `Critical` / `High` | `{counts.get('effective_critical_fails', 0)}` / `{counts.get('effective_high_fails', 0)}` |",
        f"| Блокирующие `Medium` (крит. контуры) | `{counts.get('effective_blocking_medium_fails', 0)}` |",
        f"| Боевые секреты / `.env` в Git | `{counts.get('production_secrets_count', 0)}` / `{counts.get('committed_dotenv_count', 0)}` |",
        f"| Проваленные пробы / эксплойты стенда | `{counts.get('sandbox_failed_probes', 0)}` / `{counts.get('reproduced_leads_count', 0)}` |",
        "",
        "## Мета-ворота Раздела 16 (`GATE-01 .. GATE-11`)",
        "",
        "| Ворота | Статус | Детали проверки |",
        "| :--- | :--- | :--- |",
    ]
    for gid in sorted(gates.keys()):
        g = gates[gid]
        g_status = "PASS" if g.get("passed") else ("PENDING_VPS" if gid == "GATE-07" and verdict != VERDICT_RELEASE_BLOCKED else "BLOCKED")
        lines.append(f"| `{escape_md_cell(gid)}` | **{g_status}** | {escape_md_cell(g.get('detail', ''))} |")

    lines.extend(["", "## Блокеры выкатки в продакшен", ""])
    blockers: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    for cid in sorted(effective_items.keys()):
        it = effective_items[cid]
        c_meta = cat_items[cid]
        sev = it.get("effective_severity", c_meta["severity_default"])
        if it.get("status") == "FAIL" and (
            sev in {"Critical", "High"} or (sev == "Medium" and c_meta["blocking_contour"] in BLOCKING_MEDIUM_CONTOURS)
        ):
            blockers.append((cid, it, c_meta))

    failed_gates = [(gid, g) for gid, g in sorted(gates.items()) if gid != "GATE-07" and not g.get("passed")]
    cat_probes = sandbox_data.get("category_probes") if isinstance(sandbox_data.get("category_probes"), dict) else {}
    lead_probes = sandbox_data.get("lead_probes") if isinstance(sandbox_data.get("lead_probes"), dict) else {}
    failed_cat_probes = [
        (cname, pobj) for cname, pobj in sorted(cat_probes.items())
        if isinstance(pobj, dict) and (pobj.get("status") == "error" or (pobj.get("status") == "executed" and pobj.get("passed") is False))
    ]
    repro_lead_probes = [
        (lid, lobj) for lid, lobj in sorted(lead_probes.items())
        if isinstance(lobj, dict) and lobj.get("reproduced") is True
    ]
    prod_secrets = static_scan.get("production_secrets_found") or []
    dotenv_files = static_scan.get("committed_dotenv_files") or []

    if (
        verdict != VERDICT_RELEASE_BLOCKED
        and not blockers
        and not prod_secrets
        and not dotenv_files
        and not failed_gates
        and not failed_cat_probes
        and not repro_lead_probes
    ):
        lines.append("Блокирующих дефектов кода и конфигурации репозитория не обнаружено.")
    else:
        for cid, it, c_meta in blockers:
            sev = it.get("effective_severity", c_meta["severity_default"])
            lines.extend([
                f"### `[{escape_md_cell(cid)}]` ({escape_md_cell(sev)} / `{escape_md_cell(c_meta['blocking_contour'])}`) — {escape_md_cell(it.get('finding_title_ru'))}",
                f"- **Риск:** {escape_md_cell(it.get('impact_ru'))}",
                f"- **Как исправить:** {escape_md_cell(it.get('remediation_ru'))}",
                f"- **Доказательство:** `{escape_md_cell(_format_evidence_summary(it))}`",
            ])
            first_ev = next((e for e in (it.get("evidence") or []) if isinstance(e, dict) and e.get("quote")), None)
            if first_ev is not None:
                lines.append(make_dynamic_code_fence(str(first_ev["quote"]), "text"))
            lines.append("")
        if prod_secrets or dotenv_files:
            lines.append(f"- **Секреты / `.env` в репозитории (`GATE-03`):** боевых секретов `{len(prod_secrets)}`, закоммиченных `.env` `{len(dotenv_files)}`.")
        for gid, g in failed_gates:
            lines.append(f"- **Не пройдены ворота `{escape_md_cell(gid)}`:** {escape_md_cell(g.get('detail', ''))}")
        for cname, pobj in failed_cat_probes:
            lines.append(f"- **Провалена активная проба стенда `{escape_md_cell(cname)}`:** {escape_md_cell(pobj.get('summary', ''))}")
        for lid, lobj in repro_lead_probes:
            lines.append(f"- **Воспроизведён эксплойт наводки `{escape_md_cell(lid)}`:** {escape_md_cell(lobj.get('assertion_summary', ''))}")
        if failed_gates or failed_cat_probes or repro_lead_probes or prod_secrets or dotenv_files:
            lines.append("")

    sinks = static_scan.get("dangerous_sinks") or []
    unpinned = static_scan.get("unpinned_dependencies") or []
    q_sig = verdict_data.get("quality_signals") if isinstance(verdict_data.get("quality_signals"), dict) else {}
    unaddr = q_sig.get("unaddressed_wave0_risks") or []
    if sinks or unpinned or unaddr:
        lines.extend(["", "## Сигналы статического анализатора Волны 0 (`SAST & Quality Telemetry`)", ""])
        if sinks:
            lines.append(f"- **Потенциально опасные конструкции (`dangerous_sinks`, `{len(sinks)}`):**")
            for sk in sinks[:12]:
                if isinstance(sk, dict):
                    lines.append(f"  * `{escape_md_cell(sk.get('kind'))}` в `{escape_md_cell(sk.get('file'))}:{escape_md_cell(sk.get('line'))}`")
        if unpinned:
            lines.append(f"- **Незакреплённые зависимости (`unpinned_dependencies`):** `{len(unpinned)}` (проверьте `SUP-04`).")
        if unaddr:
            lines.append(f"- **Требуют ручной перепроверки (`unaddressed_wave0_risks`, `{len(unaddr)}`):**")
            for ua in unaddr[:10]:
                if isinstance(ua, dict):
                    t_ids = ",".join(str(x) for x in (ua.get("target_checklist_ids") or []))
                    lines.append(f"  * `{escape_md_cell(ua.get('kind'))}` (`{escape_md_cell(ua.get('file'))}:{escape_md_cell(ua.get('line'))}`) -> `{escape_md_cell(t_ids)}`")
        lines.append("")

    lm = sandbox_data.get("load_metrics") if isinstance(sandbox_data.get("load_metrics"), dict) else {}
    if lm:
        lines.extend([
            "## Нагрузочный стенд и устойчивость Event Loop (`AsyncLoadProbe`)",
            "",
            "| Метрика | Значение |",
            "| :--- | :--- |",
            f"| Всего запросов / параллелизм | `{escape_md_cell(lm.get('total_requests'))}` / `{escape_md_cell(lm.get('concurrency'))}` |",
            f"| Пропускная способность (`RPS`) | `{escape_md_cell(lm.get('rps'))}` |",
            f"| Задержки `p50 / p95 / p99` (мс) | `{escape_md_cell(lm.get('p50_ms'))}` / `{escape_md_cell(lm.get('p95_ms'))}` / `{escape_md_cell(lm.get('p99_ms'))}` |",
            f"| Коды `2xx / 4xx / 5xx` / ошибки | `{escape_md_cell(lm.get('http_2xx'))}` / `{escape_md_cell(lm.get('http_4xx'))}` / `{escape_md_cell(lm.get('http_5xx'))}` / `{escape_md_cell(lm.get('unhandled_errors'))}` |",
            f"| Макс. блокировка event loop (мс) | `{escape_md_cell(lm.get('max_event_loop_lag_ms'))}` |",
            f"| Память `delta / peak` (КиБ) | `{escape_md_cell(lm.get('ram_delta_kib'))}` / `{escape_md_cell(lm.get('ram_peak_kib'))}` |",
            "",
        ])

    pending_vps = [cid for cid, it in sorted(effective_items.items()) if it.get("status") == "NEEDS_VPS"]
    if pending_vps:
        lines.extend([
            "## Пункты, ожидающие проверки живой Linux VPS (`Фаза 4Б`)",
            "",
            f"Осталось допроверить на сервере (`{len(pending_vps)}`): `{', '.join(pending_vps)}`.",
            "Сохраните вывод `vps_readonly_audit.sh` в `<run_dir>/vps_snapshot.json`, затем выполните `ingest-vps` и `compile`.",
            "",
        ])

    active_flags = [k for k, v in sorted((inventory.get("component_flags") or {}).items()) if v]
    lines.append(f"---\n*Активные контуры стека:* `{escape_md_cell(', '.join(active_flags) or 'base')}`\n")
    final_md, _ = redact_fortress_secrets("\n".join(lines))
    return final_md


def render_full_audit_registry_md(
    verdict_data: dict[str, Any],
    catalog: dict[str, Any],
) -> str:
    """Формирует `full_audit_registry.md` — полный реестр всех `352/352` пунктов по 10 шардам."""
    verdict = str(verdict_data.get("verdict", VERDICT_RELEASE_BLOCKED))
    badge = _VERDICT_BADGE.get(verdict, verdict)
    effective_items: dict[str, dict[str, Any]] = verdict_data.get("effective_items", {})

    lines: list[str] = [
        f"# Полный реестр сертификации `352/352` (`prod-fortress-auditor v{FORTRESS_AUDITOR_VERSION}`)",
        "",
        f"Вердикт: **{badge}**",
        "",
    ]
    for shard_id in SHARD_IDS:
        shard_meta = catalog["shards"][shard_id]
        lines.extend([
            f"## `{escape_md_cell(shard_id)}` — {escape_md_cell(shard_meta['title_ru'])} (`{len(shard_meta['items'])}` пунктов)",
            "",
            "| ID | Статус | Важность | Контур | Требование | Доказательство / Основание |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        quotes_to_render: list[tuple[str, str, str]] = []
        for c_item in shard_meta["items"]:
            cid = c_item["id"]
            eff = effective_items.get(cid, {})
            st = eff.get("status", "UNCHECKED")
            sev = eff.get("effective_severity", c_item["severity_default"])
            ev_sum = _format_evidence_summary(eff)
            lines.append(
                f"| `{escape_md_cell(cid)}` | **{escape_md_cell(st)}** | {escape_md_cell(sev)} | "
                f"`{escape_md_cell(c_item['blocking_contour'])}` | {escape_md_cell(c_item['title_ru'])} | {escape_md_cell(ev_sum)} |"
            )
            for ev in eff.get("evidence") or []:
                if isinstance(ev, dict) and isinstance(ev.get("quote"), str) and ev["quote"].strip():
                    loc = f"{ev.get('file', '?')}:{ev.get('start_line', '?')}-{ev.get('end_line', '?')}"
                    quotes_to_render.append((cid, loc, ev["quote"]))
                    break

        lines.append("")
        if quotes_to_render:
            lines.extend(["<details><summary>Проверенные по диску цитаты шарда</summary>", ""])
            for cid, loc, quote_txt in quotes_to_render:
                lines.append(f"**`{escape_md_cell(cid)}`** (`{escape_md_cell(loc)}`):")
                lines.append(make_dynamic_code_fence(quote_txt, "text"))
                lines.append("")
            lines.extend(["</details>", ""])

    final_md, _ = redact_fortress_secrets("\n".join(lines))
    return final_md
