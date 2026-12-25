"""`100% stdlib-only` модуль изолированной песочницы Волны 2А (`0` импортов из `backend.*`!)."""

from __future__ import annotations

import asyncio
import ipaddress
import math
import os
import socket
import time
import tracemalloc
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

try:
    from asyncio.selector_events import BaseSelectorEventLoop
except ImportError:  # pragma: no cover
    BaseSelectorEventLoop = None  # type: ignore[assignment,misc]
try:
    from asyncio.proactor_events import BaseProactorEventLoop
except ImportError:  # pragma: no cover
    BaseProactorEventLoop = None  # type: ignore[assignment,misc]
try:
    from asyncio.windows_events import IocpProactor  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover
    IocpProactor = None  # type: ignore[assignment,misc]

from . import SCHEMA_VERSION, _is_stdlib_link_or_reparse, atomic_write_json_stdlib

_LOOPBACK_IPV4_NET = ipaddress.IPv4Network("127.0.0.0/8")
_LOOPBACK_IPV6_ALLOWED = frozenset({ipaddress.IPv6Address("::1"), ipaddress.IPv6Address("::ffff:127.0.0.1")})


def _validate_loopback_host(raw_host: Any) -> None:
    if raw_host is None:
        raise PermissionError("LoopbackOnlySocketGuard: пустой (None) целевой хост запрещён.")
    if isinstance(raw_host, (bytes, bytearray)):
        if not raw_host:
            raise PermissionError("LoopbackOnlySocketGuard: пустой байтовый хост b'' запрещён.")
        try:
            host_str = bytes(raw_host).decode("ascii", errors="strict")
        except UnicodeDecodeError as exc:
            raise PermissionError("LoopbackOnlySocketGuard: не-ASCII байтовый хост запрещён.") from exc
    elif isinstance(raw_host, str):
        host_str = raw_host
    else:
        raise PermissionError(f"LoopbackOnlySocketGuard: недопустимый тип хоста {type(raw_host).__name__}.")
    if not host_str or "\x00" in host_str or host_str.strip() != host_str or "%" in host_str:
        raise PermissionError(f"LoopbackOnlySocketGuard: запрещённый хост {host_str!r}.")
    if host_str.lower() == "localhost":
        return
    try:
        ip_obj = ipaddress.ip_address(host_str)
    except ValueError as exc:
        raise PermissionError(f"LoopbackOnlySocketGuard: внешний домен/адрес запрещён ({host_str!r}).") from exc
    is_v4_loop = isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _LOOPBACK_IPV4_NET
    is_v6_loop = isinstance(ip_obj, ipaddress.IPv6Address) and (
        ip_obj in _LOOPBACK_IPV6_ALLOWED or (ip_obj.ipv4_mapped is not None and ip_obj.ipv4_mapped in _LOOPBACK_IPV4_NET)
    )
    if not (is_v4_loop or is_v6_loop):
        raise PermissionError(f"LoopbackOnlySocketGuard: IP-адрес вне loopback запрещён ({host_str}).")


def _validate_unix_socket_path(raw_addr: str | bytes | bytearray, allowed_unix_root: Path | None) -> None:
    if isinstance(raw_addr, (bytes, bytearray)):
        if not raw_addr or b"\x00" in raw_addr:
            raise PermissionError("LoopbackOnlySocketGuard: пустой или abstract AF_UNIX сокет запрещён.")
        try:
            path_str = bytes(raw_addr).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PermissionError("LoopbackOnlySocketGuard: некорректный путь AF_UNIX.") from exc
    elif isinstance(raw_addr, str) and raw_addr and "\x00" not in raw_addr:
        path_str = raw_addr
    else:
        raise PermissionError("LoopbackOnlySocketGuard: пустой или abstract AF_UNIX сокет запрещён.")
    if allowed_unix_root is None or path_str.replace("/", "\\").startswith("\\\\"):
        raise PermissionError("LoopbackOnlySocketGuard: AF_UNIX запрещён без безопасного allowed_unix_root.")
    abs_cand = Path(os.path.abspath(path_str))
    for cur in (abs_cand, *abs_cand.parents):
        if cur != cur.parent and os.path.lexists(cur) and _is_stdlib_link_or_reparse(cur):
            raise PermissionError(f"LoopbackOnlySocketGuard: симлинк в пути AF_UNIX ({cur}).")
    resolved_cand = abs_cand.resolve(strict=False)
    if resolved_cand == allowed_unix_root or not resolved_cand.is_relative_to(allowed_unix_root):
        raise PermissionError(f"LoopbackOnlySocketGuard: AF_UNIX путь вне allowed_unix_root ({resolved_cand}).")


def _validate_socket_address(address: Any, allowed_unix_root: Path | None, family: int | None = None) -> None:
    if address is None or address == "" or address == b"":
        raise PermissionError("LoopbackOnlySocketGuard: пустой или None адрес сокета запрещён.")
    af_unix = getattr(socket, "AF_UNIX", None)
    if isinstance(address, (str, bytes, bytearray)):
        if af_unix is not None and (family is None or family == af_unix):
            _validate_unix_socket_path(address, allowed_unix_root)
            return
        raise PermissionError("LoopbackOnlySocketGuard: строковый адрес вне AF_UNIX запрещён.")
    if isinstance(address, tuple) and len(address) >= 2:
        _validate_loopback_host(address[0])
        if type(address[1]) is not int or not (0 <= address[1] <= 65535):
            raise PermissionError(f"LoopbackOnlySocketGuard: недопустимый порт {address[1]!r}.")
        return
    raise PermissionError(f"LoopbackOnlySocketGuard: неподдерживаемый формат адреса {type(address).__name__}.")


def _resolve_safe_stdlib_dir(raw_dir: str | Path | None, label: str) -> Path:
    if raw_dir is None:
        raise ValueError(f"Путь {label} не может быть пустым.")
    raw = str(raw_dir).strip()
    if not raw or "\x00" in raw or raw.replace("/", "\\").startswith("\\\\"):
        raise ValueError(f"Небезопасный путь {label}.")
    rp = Path(os.path.abspath(raw))
    if not os.path.lexists(rp) or _is_stdlib_link_or_reparse(rp) or not rp.is_dir():
        raise ValueError(f"{label} не является безопасной папкой: {rp}")
    for cur in rp.parents:
        if cur != cur.parent and os.path.lexists(cur) and _is_stdlib_link_or_reparse(cur):
            raise ValueError(f"Симлинк/Junction в цепочке {label}: {cur}")
    return rp.resolve(strict=True)


class LoopbackOnlySocketGuard:
    """Контекстный менеджер строгой сетевой изоляции песочницы (только `127.0.0.0/8`, `::1`, `localhost`)."""

    def __init__(self, allowed_unix_root: Path | str | None = None) -> None:
        self._unix_root: Path | None = (
            _resolve_safe_stdlib_dir(allowed_unix_root, "allowed_unix_root") if allowed_unix_root is not None else None
        )
        self._saved: list[tuple[Any, str, Any]] = []
        self._active = False

    def _patch(self, owner: Any, attr: str, wrapper: Any) -> None:
        if owner is not None and hasattr(owner, attr):
            self._saved.append((owner, attr, getattr(owner, attr)))
            setattr(owner, attr, wrapper)

    def _check_peer(self, sock_obj: Any) -> None:
        try:
            peer = sock_obj.getpeername()
        except OSError as exc:
            raise PermissionError("LoopbackOnlySocketGuard: отправка без адреса на неподключённом сокете.") from exc
        _validate_socket_address(peer, self._unix_root, getattr(sock_obj, "family", None))

    def __enter__(self) -> LoopbackOnlySocketGuard:
        if self._active:
            return self
        uroot, check_peer = self._unix_root, self._check_peer
        o_sendto, o_sendmsg, o_create = socket.socket.sendto, getattr(socket.socket, "sendmsg", None), socket.create_connection

        def _guarded_sendto(sock: socket.socket, *args: Any) -> int:
            if len(args) not in (2, 3):
                raise PermissionError("LoopbackOnlySocketGuard: некорректное число аргументов socket.sendto.")
            _validate_socket_address(args[-1], uroot, sock.family)
            return o_sendto(sock, *args)

        def _guarded_create_conn(address: Any, *args: Any, **kwargs: Any) -> socket.socket:
            _validate_socket_address(address, uroot, socket.AF_INET)
            src = args[1] if len(args) >= 2 else kwargs.get("source_address")
            if src is not None:
                _validate_socket_address(src, uroot, socket.AF_INET)
            return o_create(address, *args, **kwargs)

        try:
            for attr in ("connect", "connect_ex", "bind"):
                orig_m = getattr(socket.socket, attr)
                self._patch(socket.socket, attr, lambda sk, ad, _o=orig_m: (_validate_socket_address(ad, uroot, sk.family), _o(sk, ad))[1])
            self._patch(socket.socket, "sendto", _guarded_sendto)
            if o_sendmsg is not None:
                def _guarded_sendmsg(sock: socket.socket, *args: Any, **kwargs: Any) -> int:
                    addr = kwargs["address"] if "address" in kwargs else (args[3] if len(args) >= 4 else None)
                    _validate_socket_address(addr, uroot, sock.family) if addr is not None else check_peer(sock)
                    return o_sendmsg(sock, *args, **kwargs)
                self._patch(socket.socket, "sendmsg", _guarded_sendmsg)

            self._patch(socket, "create_connection", _guarded_create_conn)
            for dns_name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
                orig_dns = getattr(socket, dns_name)
                self._patch(socket, dns_name, lambda *a, _o=orig_dns, **kw: (_validate_loopback_host(a[0] if a else kw.get("host", kw.get("ip_address"))), _o(*a, **kw))[1])

            for loop_cls in (BaseSelectorEventLoop, BaseProactorEventLoop):
                if loop_cls is not None and hasattr(loop_cls, "sock_connect"):
                    osc = loop_cls.sock_connect
                    async def _sc(sl: Any, sk: Any, ad: Any, _o: Any = osc) -> Any:
                        _validate_socket_address(ad, uroot, getattr(sk, "family", None))
                        return await _o(sl, sk, ad)
                    self._patch(loop_cls, "sock_connect", _sc)
                if loop_cls is not None and hasattr(loop_cls, "sock_sendto"):
                    ost = loop_cls.sock_sendto
                    async def _st(sl: Any, sk: Any, dt: Any, ad: Any, _o: Any = ost) -> Any:
                        _validate_socket_address(ad, uroot, getattr(sk, "family", None))
                        return await _o(sl, sk, dt, ad)
                    self._patch(loop_cls, "sock_sendto", _st)
            if IocpProactor is not None:
                if hasattr(IocpProactor, "connect"):
                    oic = IocpProactor.connect
                    self._patch(IocpProactor, "connect", lambda sp, cn, ad: (_validate_socket_address(ad, uroot, getattr(cn, "family", None)), oic(sp, cn, ad))[1])
                if hasattr(IocpProactor, "sendto"):
                    oist = IocpProactor.sendto
                    self._patch(IocpProactor, "sendto", lambda sp, cn, bf, flags=0, addr=None: (_validate_socket_address(addr, uroot, getattr(cn, "family", None)) if addr is not None else check_peer(cn), oist(sp, cn, bf, flags, addr))[1])
            self._active = True
            return self
        except BaseException:
            self._restore()
            raise

    def _restore(self) -> None:
        while self._saved:
            owner, attr, orig_val = self._saved.pop()
            setattr(owner, attr, orig_val)
        self._active = False

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._restore()


def _pct(vals: list[float], q: float) -> float:
    return round(vals[min(len(vals) - 1, max(0, int(math.ceil(q * len(vals))) - 1))], 2) if vals else 0.0


class AsyncLoadProbe:
    """In-process нагрузочный стенд с 10 мс монитором блокировки `asyncio` event loop и `tracemalloc`."""

    def __init__(self, total_requests: int = 100, concurrency: int = 25) -> None:
        if total_requests <= 0 or concurrency <= 0:
            raise ValueError("total_requests и concurrency обязаны быть > 0.")
        self.total_requests, self.concurrency = int(total_requests), int(min(concurrency, total_requests))

    async def run_callable(self, step_fn: Callable[[int], Awaitable[int | None]]) -> dict[str, Any]:
        loop, sem = asyncio.get_running_loop(), asyncio.Semaphore(self.concurrency)
        latencies_ms: list[float] = []
        http_2xx = http_4xx = http_5xx = unhandled_errors = 0
        max_lag_ms, interval_s = 0.0, 0.01

        async def _lag_monitor() -> None:
            nonlocal max_lag_ms
            expected = loop.time() + interval_s
            while True:
                await asyncio.sleep(interval_s)
                now = loop.time()
                max_lag_ms, expected = max(max_lag_ms, (now - expected) * 1000.0), now + interval_s

        async def _one_call(req_idx: int) -> None:
            nonlocal http_2xx, http_4xx, http_5xx, unhandled_errors
            async with sem:
                t0 = time.perf_counter()
                try:
                    code = await step_fn(req_idx)
                    st = 200 if code is None else int(code)
                    http_2xx += int(200 <= st < 400)
                    http_4xx += int(400 <= st < 500)
                    http_5xx += int(st < 200 or st >= 500)
                except Exception:
                    unhandled_errors += 1
                    http_5xx += 1
                finally:
                    latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        was_tracing = tracemalloc.is_tracing()
        tracemalloc.reset_peak() if was_tracing else tracemalloc.start()
        mem_start, _ = tracemalloc.get_traced_memory()
        monitor_task, wall_t0 = asyncio.create_task(_lag_monitor()), time.perf_counter()
        try:
            await asyncio.gather(*(_one_call(i) for i in range(self.total_requests)))
        finally:
            monitor_task.cancel()
            await asyncio.gather(monitor_task, return_exceptions=True)
            mem_end, mem_peak = tracemalloc.get_traced_memory()
            if not was_tracing:
                tracemalloc.stop()

        elapsed_s = max(1e-6, time.perf_counter() - wall_t0)
        latencies_ms.sort()
        return {
            "total_requests": self.total_requests, "concurrency": self.concurrency, "rps": round(self.total_requests / elapsed_s, 2),
            "p50_ms": _pct(latencies_ms, 0.50), "p95_ms": _pct(latencies_ms, 0.95), "p99_ms": _pct(latencies_ms, 0.99),
            "http_2xx": http_2xx, "http_4xx": http_4xx, "http_5xx": http_5xx, "unhandled_errors": unhandled_errors,
            "max_event_loop_lag_ms": round(max_lag_ms, 2),
            "ram_delta_kib": round((mem_end - mem_start) / 1024.0, 2), "ram_peak_kib": round(mem_peak / 1024.0, 2),
        }

    run = run_callable

    async def run_asgi(self, asgi_app: Callable[..., Awaitable[Any]], method: str = "GET", path: str = "/", headers: list[tuple[bytes, bytes]] | None = None, body: bytes = b"") -> dict[str, Any]:
        parsed, raw_headers = urlsplit(path), list(headers or [])
        if not any(k.lower() == b"host" for k, _ in raw_headers):
            raw_headers.append((b"host", b"127.0.0.1"))

        async def _asgi_step(_idx: int) -> int:
            status_code, sent_body = 500, False
            response_complete = asyncio.Event()
            scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method.upper(), "scheme": "http", "path": parsed.path or "/", "query_string": parsed.query.encode("utf-8"), "headers": raw_headers, "client": ("127.0.0.1", 50000), "server": ("127.0.0.1", 8000)}

            async def _receive() -> dict[str, Any]:
                nonlocal sent_body
                if not sent_body:
                    sent_body = True
                    return {"type": "http.request", "body": body, "more_body": False}
                await response_complete.wait()
                return {"type": "http.disconnect"}

            async def _send(msg: dict[str, Any]) -> None:
                nonlocal status_code
                mtype = msg.get("type")
                if mtype == "http.response.start":
                    status_code = int(msg.get("status", 500))
                elif mtype == "http.response.body" and not msg.get("more_body", False):
                    response_complete.set()

            try:
                await asgi_app(scope, _receive, _send)
            finally:
                response_complete.set()
            return status_code

        return await self.run_callable(_asgi_step)


def write_sandbox_results(run_dir: str | Path, category_probes: dict[str, dict[str, Any]] | None = None, lead_probes: dict[str, dict[str, Any]] | None = None, load_metrics: dict[str, Any] | None = None) -> dict[str, Any]:
    """Атомарно сохраняет `<run_dir>/sandbox_results.json` по схеме Волны 2А."""
    target_dir = _resolve_safe_stdlib_dir(run_dir, "run_dir")
    payload: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "category_probes": dict(category_probes or {}), "lead_probes": dict(lead_probes or {}), "load_metrics": dict(load_metrics) if load_metrics is not None else {}}
    atomic_write_json_stdlib(target_dir / "sandbox_results.json", payload)
    return payload
