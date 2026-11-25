from __future__ import annotations

import sys
from typing import Any, Callable, Protocol

from .config import AppConfig, VALID_PROTOCOLS
from .firewall import Firewall, FirewallError
from .models import BlockedEntry, TrafficRow
from .resolver import Resolver
from .statistics import TrafficStore


class CaptureLike(Protocol):
    def start(self) -> None: ...

    def stop(self) -> None: ...


CaptureFactory = Callable[
    [Callable[[str, str, int, int | None], None], Callable[[Exception], None]],
    CaptureLike,
]


class TrafficController:
    """Связывает захват, статистику, iptables и GUI"""

    def __init__(
        self,
        config: AppConfig,
        resolver: Resolver | None = None,
        firewall: Firewall | None = None,
        store: TrafficStore | None = None,
        capture_factory: CaptureFactory | None = None,
    ) -> None:
        self.config = config
        self.resolver = resolver or Resolver()
        self.firewall = firewall or Firewall()
        self.store = store or TrafficStore(
            window_seconds=config.limits.window_seconds,
            count_limit=config.limits.count,
            size_limit_bytes=int(config.limits.size_mb * 1024 * 1024),
        )
        self._capture_factory = capture_factory
        self._capture: CaptureLike | None = None
        self._running = False
        self._selected: set[str] = set(config.network.protocols)
        self._blocked: dict[str, BlockedEntry] = {}
        self._whitelist_entries: list[str] = []
        self._last_capture_error: Exception | None = None
        self.set_whitelist(config.whitelist)

    @property
    def running(self) -> bool:
        return self._running

    @property
    def selected_protocols(self) -> set[str]:
        return set(self._selected)

    @property
    def whitelist_entries(self) -> list[str]:
        return list(self._whitelist_entries)

    @property
    def last_capture_error(self) -> Exception | None:
        return self._last_capture_error

    def start(self) -> None:
        """Сбрасывает сессию и начинает захват заново"""

        self._release_blocks()
        self.stop_capture()
        self.store.reset()
        self._blocked.clear()
        self._last_capture_error = None

        factory = self._capture_factory or self._default_capture_factory
        capture = factory(self._on_packet, self._on_error)
        try:
            capture.start()
        except Exception:
            self._capture = None
            self._running = False
            raise
        self._capture = capture
        self._running = True

    def stop_capture(self) -> None:
        capture = self._capture
        self._capture = None
        self._running = False
        if capture is not None:
            capture.stop()

    def shutdown(self) -> None:
        self.stop_capture()
        self._release_blocks()

    def set_protocols(self, protocols: set[str] | list[str]) -> None:
        selected = {item.lower() for item in protocols}
        unknown = selected - set(VALID_PROTOCOLS)
        if unknown:
            raise ValueError(f"Неизвестные протоколы: {', '.join(sorted(unknown))}")
        self._selected = selected

    def set_limits(
        self,
        count: int,
        size_mb: float,
        window_seconds: float,
    ) -> None:
        self.store.configure(
            window_seconds=window_seconds,
            count_limit=count,
            size_limit_bytes=int(size_mb * 1024 * 1024),
        )

    def received_rows(self) -> list[TrafficRow]:
        return self.store.snapshot()

    def suspicious_rows(self) -> list[TrafficRow]:
        return self.store.suspicious_snapshot()

    def blocked_rows(self) -> list[BlockedEntry]:
        return sorted(self._blocked.values(), key=lambda entry: _sort_key(entry.ip))

    def block(self, ip: str) -> bool:
        if ip in self._blocked:
            return False
        max_count, max_bytes = self.store.maxima(ip)
        port = self.store.last_port(ip)
        method = self.store.last_method(ip)
        self.firewall.block(ip)
        self._blocked[ip] = BlockedEntry(
            ip=ip,
            max_count=max_count,
            max_bytes=max_bytes,
            port=port,
            method=method,
        )
        self.store.mark_blocked(ip)
        return True

    def unblock(self, ip: str) -> bool:
        if ip not in self._blocked:
            return False
        self.firewall.unblock(ip)
        del self._blocked[ip]
        self.store.unblock(ip, reset=True)
        return True

    def set_whitelist(self, entries: list[str]) -> None:
        cleaned: list[str] = []
        for item in entries:
            value = (item or "").strip()
            if value and value not in cleaned:
                cleaned.append(value)

        resolved: set[str] = set()
        for entry in cleaned:
            resolved.update(self.resolver.resolve_ipv4(entry))

        self._whitelist_entries = cleaned
        self.config.whitelist = list(cleaned)
        self.store.set_whitelist(resolved)

    def add_whitelist(self, entry: str) -> bool:
        value = (entry or "").strip()
        if not value or value in self._whitelist_entries:
            return False
        self.set_whitelist([*self._whitelist_entries, value])
        return True

    def remove_whitelist(self, entry: str) -> bool:
        if entry not in self._whitelist_entries:
            return False
        self.set_whitelist([item for item in self._whitelist_entries if item != entry])
        return True

    def _on_packet(
        self, kind: str, source: str, size: int, port: int | None = None
    ) -> None:
        if kind == "http":
            if "http" not in self._selected and "tcp" not in self._selected:
                return
        elif kind not in self._selected:
            return
        self.store.record(source, size, port, kind)

    def _on_error(self, exc: Exception) -> None:
        self._last_capture_error = exc
        print(f"Ошибка захвата: {exc}", file=sys.stderr)

    def _release_blocks(self) -> None:
        for ip in list(self._blocked):
            try:
                self.firewall.unblock(ip)
            except FirewallError as exc:
                print(f"Не удалось снять блокировку {ip}: {exc}", file=sys.stderr)
        self._blocked.clear()

    def _default_capture_factory(
        self,
        on_packet: Callable[[str, str, int, int | None], None],
        on_error: Callable[[Exception], None],
    ) -> CaptureLike:
        from .capture import PacketCapture

        return PacketCapture(self.config.network, on_packet, on_error)


def _sort_key(ip: str) -> tuple[int, Any]:
    import ipaddress

    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except ValueError:
        return (1, ip)
