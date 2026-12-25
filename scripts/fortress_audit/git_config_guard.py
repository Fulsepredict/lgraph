r"""
Детерминированный `Fail-Closed` валидатор `.git/config` и `.git/config.worktree` по грамматике `git/config.c`.

Почему используется побайтовый/посимвольный автомат вместо `str.splitlines()` и регулярных выражений по сырому тексту:
1. В `git/config.c` (`get_next_char`) переводом строки считается только `\n` (с нормализацией `\r\n -> \n`),
   тогда как `str.splitlines()` режет строку по `\r`, `\x0b`, `\x0c`, `\x85`, `\u2028`, `\u2029` (см. также CVE-2025-48384).
2. В `parse_value()` кавычки работают как переключатель `quote = 1 - quote` (`partial quoting`), поэтому запись
   `worktree = "/""/192.0.2.1/share"` или `/"\\"192.0.2.1/share` склеивается внутри `git.exe` в UNC-путь `//192.0.2.1/share`.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from backend.core.config import is_reparse_or_symlink

_MAX_GIT_CONFIG_BYTES: int = 256 * 1024
_GIT_URL_SCHEME_RE = re.compile(r"(?i)\b(?:https?|ssh|git|ftps?|socks5h?)://")
_GIT_DOUBLE_SLASH_RE = re.compile(r"[\\/]{2,}")
_GIT_KEY_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_GIT_KEY_CHARS = _GIT_KEY_START | frozenset("0123456789-")
_GIT_SEC_CHARS = _GIT_KEY_CHARS | frozenset(".")
_GIT_ESCAPES: dict[str, str] = {"\\": "\\", '"': '"', "n": "\n", "t": "\t", "b": "\b"}
_FORBIDDEN_UTF8_SEQS: tuple[bytes, ...] = (b"\xc2\x85", b"\xe2\x80\xa8", b"\xe2\x80\xa9")


def _has_unc_or_device_path(decoded: str, *, forbid_urls: bool = False) -> bool:
    if not decoded:
        return False
    target = decoded if forbid_urls else _GIT_URL_SCHEME_RE.sub("scheme_", decoded)
    return bool(_GIT_DOUBLE_SLASH_RE.search(target))


def _parse_git_config_value(text: str, pos: int) -> tuple[str | None, int]:
    """Посимвольный аналог `parse_value()` из `git/config.c` (`quote = 1 - quote`, `\\\n`, escape, `#`/`;`)."""
    n = len(text)
    in_quote = False
    in_comment = False
    pending_spaces = 0
    out: list[str] = []

    while pos < n:
        ch = text[pos]
        pos += 1
        if ch == "\n":
            return (None, pos) if in_quote else ("".join(out), pos)
        if in_comment:
            continue
        if ch in (" ", "\t") and not in_quote:
            if out:
                pending_spaces += 1
            continue
        if not in_quote and ch in (";", "#"):
            in_comment = True
            continue
        if pending_spaces:
            out.append(" " * pending_spaces)
            pending_spaces = 0
        if ch == '"':
            in_quote = not in_quote
            continue
        if ch == "\\":
            if pos >= n:
                return None, pos
            esc = text[pos]
            pos += 1
            if esc == "\n":
                continue
            mapped = _GIT_ESCAPES.get(esc)
            if mapped is None:
                return None, pos
            out.append(mapped)
            continue
        out.append(ch)

    return (None, pos) if in_quote else ("".join(out), pos)


def is_safe_local_git_config(cfg_path: Path) -> bool:
    """Возвращает `True` только для синтаксически чистого `.git/config` без `[include*]` и UNC/SMB/device-путей."""
    if not os.path.lexists(cfg_path):
        return True
    if is_reparse_or_symlink(cfg_path) or not cfg_path.is_file():
        return False
    try:
        if cfg_path.stat().st_size > _MAX_GIT_CONFIG_BYTES:
            return False
        raw_bytes = cfg_path.read_bytes()
    except OSError:
        return False

    if b"\x00" in raw_bytes or any(seq in raw_bytes for seq in _FORBIDDEN_UTF8_SEQS):
        return False
    no_bom = raw_bytes[3:] if raw_bytes.startswith(b"\xef\xbb\xbf") else raw_bytes
    norm_bytes = no_bom.replace(b"\r\n", b"\n")
    if any((b < 32 and b not in (9, 10)) or b == 127 for b in norm_bytes):
        return False

    text = norm_bytes.decode("latin-1")
    pos = 0
    n = len(text)
    sec_base = ""

    while pos < n:
        ch = text[pos]
        if ch in (" ", "\t", "\n"):
            pos += 1
            continue
        if ch in ("#", ";"):
            nl = text.find("\n", pos)
            pos = n if nl == -1 else nl + 1
            continue
        if ch == "[":
            pos += 1
            sec_start = pos
            while pos < n and text[pos] in _GIT_SEC_CHARS:
                pos += 1
            sec_raw = text[sec_start:pos]
            if not sec_raw:
                return False
            sec_base = sec_raw.split(".", 1)[0].lower()
            if sec_base in {"include", "includeif"} or _has_unc_or_device_path(sec_raw, forbid_urls=True):
                return False
            if pos < n and text[pos] == "]":
                pos += 1
                continue
            if pos < n and text[pos] in (" ", "\t"):
                while pos < n and text[pos] in (" ", "\t"):
                    pos += 1
                if pos >= n or text[pos] != '"':
                    return False
                pos += 1
                sub_out: list[str] = []
                while True:
                    if pos >= n or text[pos] == "\n":
                        return False
                    sch = text[pos]
                    pos += 1
                    if sch == '"':
                        break
                    if sch == "\\":
                        if pos >= n or text[pos] == "\n":
                            return False
                        sub_out.append(text[pos])
                        pos += 1
                    else:
                        sub_out.append(sch)
                if pos >= n or text[pos] != "]":
                    return False
                pos += 1
                if _has_unc_or_device_path("".join(sub_out), forbid_urls=(sec_base == "core")):
                    return False
                continue
            return False

        if ch in _GIT_KEY_START and sec_base:
            pos += 1
            while pos < n and text[pos] in _GIT_KEY_CHARS:
                pos += 1
            while pos < n and text[pos] in (" ", "\t"):
                pos += 1
            if pos >= n or text[pos] == "\n":
                pos += 1
                continue
            if text[pos] in ("#", ";"):
                nl = text.find("\n", pos)
                pos = n if nl == -1 else nl + 1
                continue
            if text[pos] != "=":
                return False
            val_decoded, pos = _parse_git_config_value(text, pos + 1)
            if val_decoded is None or _has_unc_or_device_path(val_decoded, forbid_urls=(sec_base == "core")):
                return False
            continue

        return False

    return True
