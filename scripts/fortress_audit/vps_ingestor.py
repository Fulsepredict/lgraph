"""
Разбор серверного снимка Фазы 4Б (`vps_snapshot.json` -> `vps_ingested_overrides.json`, `v2.1.0`).
Экспортирует чистую функцию `evaluate_vps_snapshot` для криптографической верификации в Трибунале.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Callable

from backend.core.config import (
    _assert_no_reparse_in_chain,
    _normalize_win32_extended_local_path,
    is_reparse_or_symlink,
)

from . import (
    DOCKER_VPS_RULE_IDS,
    SCHEMA_VERSION,
    SUPPORTED_VPS_RULE_IDS,
    VALID_VPS_COLLECTION_STATUSES,
    atomic_write_json_stdlib,
)
from .models_and_paths import open_existing_run_dir, read_safe_json_artifact, redact_fortress_secrets

MAX_VPS_SNAPSHOT_BYTES: int = 4 * 1024 * 1024
RuleEvalFn = Callable[[dict[str, Any]], tuple[bool, str, str, str, str]]


def _as_int_list(val: Any) -> list[int]:
    return [x for x in val if type(x) is int] if isinstance(val, list) else []


def _res(ok: bool, summary: str, title: str, impact: str, fix: str) -> tuple[bool, str, str, str, str]:
    return (ok, summary, "" if ok else title, "" if ok else impact, "" if ok else fix)


def _eval_infra_01(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    pub, sens, unexp = _as_int_list(sec.get("public_ports")), _as_int_list(sec.get("public_sensitive_ports")), _as_int_list(sec.get("unexpected_public_ports"))
    return _res(
        not sens and not unexp,
        f"public_ports={pub}, sensitive={sens}, unexpected={unexp}",
        "Открыты лишние или опасные публичные порты на VPS",
        "Прямой доступ из интернета к внутренним портам сервера.",
        "Закрыть лишние порты в UFW/nftables и привязать сервисы к 127.0.0.1.",
    )


def _eval_infra_02(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    sens = _as_int_list(sec.get("public_sensitive_ports"))
    return _res(
        not sens,
        f"public_sensitive_ports={sens}",
        "Порты СУБД/кеша/брокера доступны на публичном интерфейсе",
        "Риск перебора паролей и компрометации БД/Redis напрямую из сети.",
        "Привязать БД и Redis строго к 127.0.0.1 или внутренней Docker-сети.",
    )


def _eval_infra_03(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    active = sec.get("active") is True
    return _res(
        active,
        f"active={active}, backend={sec.get('backend') or 'none'}",
        "Межсетевой экран (firewall) на VPS не активен",
        "Любой случайно опубликованный порт мгновенно виден всему интернету.",
        "Включить UFW или nftables с политикой deny incoming по умолчанию.",
    )


def _eval_infra_04(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    rl = str(sec.get("permit_root_login") or "").strip().lower()
    pa = str(sec.get("password_authentication") or "").strip().lower()
    return _res(
        rl == "no" and pa == "no",
        f"permit_root_login={rl}, password_authentication={pa}",
        "Небезопасная конфигурация SSH-демона (root или парольный вход)",
        "Уязвимость к брутфорсу SSH на боевом сервере.",
        "Установить PermitRootLogin no и PasswordAuthentication no в sshd_config.",
    )


def _eval_infra_05(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    certs = sec.get("certs_found") if type(sec.get("certs_found")) is int else 0
    raw_days = sec.get("min_days_remaining")
    days = raw_days if isinstance(raw_days, (int, float)) and not isinstance(raw_days, bool) else -1
    return _res(
        certs >= 1 and days >= 14,
        f"certs_found={certs}, min_days_remaining={days}",
        "TLS-сертификаты отсутствуют или истекают менее чем через 14 дней",
        "Остановка HTTPS и Telegram Webhook из-за просроченного сертификата.",
        "Настроить автопродление Let's Encrypt / Caddy и обновить сертификат.",
    )


def _eval_bool_field(field_name: str, expected: bool, title: str, impact: str, fix: str, docker_mode: bool = False) -> RuleEvalFn:
    def _fn(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
        val = sec.get(field_name)
        if docker_mode:
            cnt = sec.get("containers_count") if type(sec.get("containers_count")) is int else 0
            ok = True if (cnt == 0 and expected is True) else (val is expected)
            return _res(ok, f"containers_count={cnt}, {field_name}={val}", title, impact, fix)
        return _res(val is expected, f"{field_name}={val}", title, impact, fix)

    return _fn


def _eval_db_18(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    sched = sec.get("scheduled") is True
    items = sec.get("schedules_found") if isinstance(sec.get("schedules_found"), list) else []
    return _res(
        sched and len(items) >= 1,
        f"scheduled={sched}, schedules_found={len(items)}",
        "Не обнаружено активное расписание резервного копирования БД на VPS",
        "Полная потеря данных клиентов при сбое диска или ошибочной миграции.",
        "Настроить systemd-таймер или cron регулярного дампа БД с выгрузкой вне сервера.",
    )


def _eval_ops_09(sec: dict[str, Any]) -> tuple[bool, str, str, str, str]:
    disk = sec.get("disk_used_pct") if type(sec.get("disk_used_pct")) is int else 100
    inode = sec.get("inode_used_pct") if type(sec.get("inode_used_pct")) is int else 100
    mem = sec.get("mem_available_mb") if type(sec.get("mem_available_mb")) is int else 0
    return _res(
        disk < 85 and inode < 85 and mem >= 128,
        f"disk_used_pct={disk}, inode_used_pct={inode}, mem_available_mb={mem}",
        "Критическое исчерпание диска, inodes или свободной памяти на VPS",
        "Риск OOM-killer и отказа записи транзакций на проде.",
        "Очистить диск/логи и увеличить ресурсы сервера до запаса >= 20%.",
    )


VPS_INGESTOR_RULE_MAP: dict[str, tuple[str, str, RuleEvalFn]] = {
    "INFRA-01": ("ports", "High", _eval_infra_01),
    "INFRA-02": ("ports", "Critical", _eval_infra_02),
    "INFRA-03": ("firewall", "High", _eval_infra_03),
    "INFRA-04": ("ssh", "Medium", _eval_infra_04),
    "INFRA-05": ("tls", "High", _eval_infra_05),
    "INFRA-06": ("nginx_or_proxy", "High", _eval_bool_field("https_configured", True, "На обратном прокси не настроен принудительный HTTPS", "Передача трафика и токенов в открытом виде.", "Включить TLS и редирект 80 -> 443 в Nginx/Caddy.")),
    "INFRA-07": ("nginx_or_proxy", "High", _eval_bool_field("safe_forwarded_headers", True, "Небезопасная перезапись X-Forwarded-For / Real-IP на прокси", "Обход IP rate-limit и подделка клиентского IP.", "Перезаписывать X-Real-IP / X-Forwarded-For адресом $remote_addr.")),
    "INFRA-10": ("docker", "High", _eval_bool_field("non_root_all", True, "Контейнеры запущены от пользователя root", "Побег из контейнера даёт полный root на хосте.", "Задать непривилегированного USER в Dockerfile.", True)),
    "INFRA-13": ("docker", "Medium", _eval_bool_field("limits_configured_all", True, "Не заданы лимиты памяти/CPU у контейнеров", "Утечка памяти в одном контейнере положит весь VPS.", "Задать mem_limit / deploy.resources.limits.", True)),
    "INFRA-14": ("docker", "Critical", _eval_bool_field("docker_sock_mounted", False, "В контейнер проброшен /var/run/docker.sock", "Эквивалент полного root-доступа к хост-серверу.", "Убрать монтирование docker.sock из рабочих контейнеров.", True)),
    "INFRA-15": ("docker", "Medium", _eval_bool_field("healthcheck_ok", True, "Контейнеры без активного HEALTHCHECK", "Оркестратор не перезапустит зависший сервис.", "Добавить HEALTHCHECK в Dockerfile / compose.", True)),
    "INFRA-16": ("docker", "Medium", _eval_bool_field("log_rotation_ok", True, "Не ограничены размеры json-file логов Docker", "Бесконечный рост логов контейнеров переполнит диск.", "Задать max-size и max-file в compose/daemon.json.", True)),
    "DB-18": ("backups", "High", _eval_db_18),
    "OPS-05": ("logs", "Medium", _eval_bool_field("rotation_configured", True, "Не настроена ротация логов на сервере", "Исчерпание диска логами и остановка СУБД.", "Настроить logrotate и лимиты journald SystemMaxUse.")),
    "OPS-09": ("resources", "High", _eval_ops_09),
    "OPS-11": ("ntp", "High", _eval_bool_field("synchronized", True, "Системные часы VPS не синхронизированы по NTP", "Сбои проверки Telegram auth_date, JWT exp/iat и подписей платежей.", "Включить systemd-timesyncd или chronyd.")),
}

if frozenset(VPS_INGESTOR_RULE_MAP.keys()) != SUPPORTED_VPS_RULE_IDS:
    raise RuntimeError("Нарушен замкнутый контракт SUPPORTED_VPS_RULE_IDS != VPS_INGESTOR_RULE_MAP.")


def evaluate_vps_snapshot(snapshot: dict[str, Any], *, has_docker: bool = False) -> dict[str, Any]:
    """Чистая детерминированная оценка `vps_snapshot.json` по всем 16 `SUPPORTED_VPS_RULE_IDS`."""
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("sections"), dict):
        raise ValueError("В снимке VPS отсутствует корневой объект sections.")
    sections: dict[str, Any] = snapshot["sections"]
    evaluated_items: dict[str, dict[str, Any]] = {}

    for rule_id in sorted(VPS_INGESTOR_RULE_MAP.keys()):
        sec_name, default_sev, eval_fn = VPS_INGESTOR_RULE_MAP[rule_id]
        sec_obj = sections.get(sec_name)
        if not isinstance(sec_obj, dict):
            raise ValueError(f"В снимке VPS отсутствует обязательная секция {sec_name!r} для {rule_id}.")
        c_status = sec_obj.get("collection_status")
        if c_status not in VALID_VPS_COLLECTION_STATUSES:
            raise ValueError(f"Недопустимый collection_status={c_status!r} в секции {sec_name!r}.")
        if c_status != "ok":
            if sec_name == "firewall" and c_status == "tool_missing":
                evaluated_items[rule_id] = {
                    "status": "FAIL",
                    "severity": default_sev,
                    "finding_title_ru": "На VPS не установлен ни один межсетевой экран (ufw/firewalld/nftables/iptables)",
                    "impact_ru": "Отсутствие пакетного фильтра оставляет внутренние порты сервера без сетевой защиты.",
                    "remediation_ru": "Установить и активировать UFW или nftables с политикой deny incoming по умолчанию.",
                    "vps_fact": {"section": sec_name, "summary": "collection_status=tool_missing"},
                }
                continue
            evaluated_items[rule_id] = {
                "status": "NEEDS_VPS",
                "severity": default_sev,
                "finding_title_ru": "",
                "impact_ru": "",
                "remediation_ru": "",
                "vps_fact": {"section": sec_name, "summary": redact_fortress_secrets(f"collection_status={c_status}")[0]},
            }
            continue
        cnt_val = sec_obj.get("containers_count") if type(sec_obj.get("containers_count")) is int else 0
        if has_docker and rule_id in DOCKER_VPS_RULE_IDS and cnt_val == 0:
            evaluated_items[rule_id] = {
                "status": "NEEDS_VPS",
                "severity": default_sev,
                "finding_title_ru": "",
                "impact_ru": "",
                "remediation_ru": "",
                "vps_fact": {"section": sec_name, "summary": "containers_count=0 (контейнеры проекта не запущены на VPS)"},
            }
            continue
        passed, raw_sum, raw_title, raw_impact, raw_fix = eval_fn(sec_obj)
        evaluated_items[rule_id] = {
            "status": "PASS" if passed else "FAIL",
            "severity": default_sev,
            "finding_title_ru": redact_fortress_secrets(raw_title)[0],
            "impact_ru": redact_fortress_secrets(raw_impact)[0],
            "remediation_ru": redact_fortress_secrets(raw_fix)[0],
            "vps_fact": {"section": sec_name, "summary": redact_fortress_secrets(raw_sum)[0]},
        }
    return {"items": evaluated_items}


def _read_validated_vps_file(raw_vps_path: str | Path) -> tuple[Path, bytes, dict[str, Any]]:
    if raw_vps_path is None:
        raise ValueError("Путь к vps_snapshot.json не может быть пустым.")
    raw_str = str(raw_vps_path).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Путь к vps_snapshot.json пуст или содержит нулевые байты.")
    abs_path = Path(os.path.abspath(_normalize_win32_extended_local_path(raw_str)))
    if not os.path.lexists(abs_path) or is_reparse_or_symlink(abs_path) or not abs_path.is_file():
        raise ValueError(f"Файл снимка VPS не найден или является симлинком: {abs_path}")
    _assert_no_reparse_in_chain(abs_path, existing_only=False, label="vps_json")
    if abs_path.stat().st_size > MAX_VPS_SNAPSHOT_BYTES:
        raise ValueError(f"Размер снимка VPS превышает лимит {MAX_VPS_SNAPSHOT_BYTES} байт.")
    raw_bytes = abs_path.read_bytes()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Некорректный UTF-8 JSON в снимке VPS: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Корневой элемент vps_snapshot.json должен быть объектом.")
    return abs_path.resolve(strict=True), raw_bytes, parsed


def redact_vps_json_tree(node: Any) -> tuple[Any, bool]:
    """Рекурсивно маскирует секреты в распарсенном JSON-дереве без порчи экранированных кавычек `\\\"`."""
    if isinstance(node, str):
        return redact_fortress_secrets(node)
    if isinstance(node, list):
        out_list: list[Any] = []
        hit_any = False
        for item in node:
            red_item, hit = redact_vps_json_tree(item)
            out_list.append(red_item)
            hit_any = hit_any or hit
        return out_list, hit_any
    if isinstance(node, dict):
        out_dict: dict[str, Any] = {}
        hit_any = False
        for raw_k, raw_v in node.items():
            ks = str(raw_k)
            red_k, hk = redact_fortress_secrets(ks)
            if isinstance(raw_v, str):
                red_v, hv = redact_fortress_secrets(raw_v)
                if not hv:
                    probe_pair = f'"{ks}": "{raw_v}"'
                    red_pair, hpair = redact_fortress_secrets(probe_pair)
                    if hpair and red_pair == f'"{ks}": "<REDACTED_SECRET>"':
                        red_v, hv = "<REDACTED_SECRET>", True
                out_dict[red_k] = red_v
                hit_any = hit_any or hk or hv
            else:
                red_v, hv = redact_vps_json_tree(raw_v)
                out_dict[red_k] = red_v
                hit_any = hit_any or hk or hv
        return out_dict, hit_any
    return node, False


def ingest_vps_snapshot(
    raw_run_dir: str | Path,
    raw_vps_json_path: str | Path,
    raw_project_root: str | Path | None = None,
) -> dict[str, Any]:
    """Валидирует `vps_snapshot.json` (`<= 4 МиБ`), маскирует секреты в JSON-дереве и пишет `vps_ingested_overrides.json`."""
    run_dir, _ = open_existing_run_dir(raw_run_dir, raw_project_root)
    inv = read_safe_json_artifact(run_dir / "inventory.json")
    comp_flags = inv.get("component_flags") if isinstance(inv.get("component_flags"), dict) else {}
    src_path, raw_bytes, parsed = _read_validated_vps_file(raw_vps_json_path)
    cleaned_parsed, had_secrets = redact_vps_json_tree(parsed)
    evaluated = evaluate_vps_snapshot(cleaned_parsed, has_docker=bool(comp_flags.get("has_docker")))
    canonical_snap = run_dir / "vps_snapshot.json"
    if had_secrets or src_path != canonical_snap.resolve(strict=False):
        atomic_write_json_stdlib(canonical_snap, cleaned_parsed)
        final_snap_bytes = canonical_snap.read_bytes()
    else:
        final_snap_bytes = raw_bytes
    overrides_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "snapshot_sha256": hashlib.sha256(final_snap_bytes).hexdigest(),
        "items": evaluated["items"],
    }
    atomic_write_json_stdlib(run_dir / "vps_ingested_overrides.json", overrides_payload)
    return overrides_payload
