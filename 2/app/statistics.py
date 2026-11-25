from __future__ import annotations

import ipaddress
import threading
import time
from collections import deque
from typing import Callable

from .models import TrafficRow

Event = tuple[float, int]


class TrafficStore:
    """Потокобезопасная статистика по source IP в скользящем окне T"""

    def __init__(
        self,
        window_seconds: float = 5.0,
        count_limit: int = 100,
        size_limit_bytes: int = 10 * 1024 * 1024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self._window_seconds = float(window_seconds)
        self._count_limit = int(count_limit)
        self._size_limit_bytes = int(size_limit_bytes)

        self._events: dict[str, deque[Event]] = {}
        self._totals: dict[str, int] = {}
        self._max_count: dict[str, int] = {}
        self._max_bytes: dict[str, int] = {}
        self._ports: dict[str, int | None] = {}
        self._methods: dict[str, str | None] = {}
        self._known: set[str] = set()
        self._suspicious: set[str] = set()
        self._blocked: set[str] = set()
        self._whitelist: set[str] = set()

    @property
    def window_seconds(self) -> float:
        with self._lock:
            return self._window_seconds

    def configure(
        self,
        window_seconds: float | None = None,
        count_limit: int | None = None,
        size_limit_bytes: int | None = None,
    ) -> None:
        with self._lock:
            if window_seconds is not None:
                self._window_seconds = max(0.001, float(window_seconds))
            if count_limit is not None:
                self._count_limit = max(1, int(count_limit))
            if size_limit_bytes is not None:
                self._size_limit_bytes = max(1, int(size_limit_bytes))

    def record(
        self,
        ip: str,
        size: int,
        port: int | None = None,
        method: str | None = None,
        now: float | None = None,
    ) -> None:
        if not ip:
            return
        moment = self._clock() if now is None else now
        size = max(0, int(size))

        with self._lock:
            if ip in self._blocked:
                return

            events = self._events.setdefault(ip, deque())
            events.append((moment, size))
            self._known.add(ip)
            self._ports[ip] = port
            self._methods[ip] = method
            self._totals[ip] = self._totals.get(ip, 0) + size
            self._trim(ip, moment)

            count = len(events)
            total = self._totals.get(ip, 0)
            if count > self._max_count.get(ip, 0):
                self._max_count[ip] = count
            if total > self._max_bytes.get(ip, 0):
                self._max_bytes[ip] = total

            if ip not in self._whitelist and (
                count > self._count_limit or total > self._size_limit_bytes
            ):
                self._suspicious.add(ip)

    def snapshot(self, now: float | None = None) -> list[TrafficRow]:
        moment = self._clock() if now is None else now
        with self._lock:
            self._trim_all(moment)
            rows = [
                self._row(ip)
                for ip in self._known
                if ip not in self._blocked
            ]
        rows.sort(key=lambda row: _sort_key(row.ip))
        return rows

    def suspicious_snapshot(self, now: float | None = None) -> list[TrafficRow]:
        moment = self._clock() if now is None else now
        with self._lock:
            self._trim_all(moment)
            rows = [
                self._row(ip)
                for ip in self._suspicious
                if ip not in self._blocked
            ]
        rows.sort(key=lambda row: _sort_key(row.ip))
        return rows

    def maxima(self, ip: str) -> tuple[int, int]:
        with self._lock:
            return self._max_count.get(ip, 0), self._max_bytes.get(ip, 0)

    def last_port(self, ip: str) -> int | None:
        with self._lock:
            return self._ports.get(ip)

    def last_method(self, ip: str) -> str | None:
        with self._lock:
            return self._methods.get(ip)

    def set_whitelist(self, ips: set[str]) -> None:
        with self._lock:
            self._whitelist = set(ips)
            self._suspicious.difference_update(self._whitelist)

    def mark_blocked(self, ip: str) -> None:
        with self._lock:
            self._blocked.add(ip)
            self._suspicious.discard(ip)

    def unblock(self, ip: str, reset: bool = True) -> None:
        with self._lock:
            self._blocked.discard(ip)
            if reset:
                self._events.pop(ip, None)
                self._totals.pop(ip, None)
                self._max_count.pop(ip, None)
                self._max_bytes.pop(ip, None)
                self._ports.pop(ip, None)
                self._methods.pop(ip, None)
                self._suspicious.discard(ip)
            self._known.add(ip)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
            self._totals.clear()
            self._max_count.clear()
            self._max_bytes.clear()
            self._ports.clear()
            self._methods.clear()
            self._known.clear()
            self._suspicious.clear()
            self._blocked.clear()

    def _trim(self, ip: str, now: float) -> None:
        events = self._events.get(ip)
        if not events:
            return
        cutoff = now - self._window_seconds
        removed = 0
        while events and events[0][0] < cutoff:
            _, size = events.popleft()
            removed += size
        if removed:
            self._totals[ip] = max(0, self._totals.get(ip, 0) - removed)

    def _trim_all(self, now: float) -> None:
        for ip in self._events:
            self._trim(ip, now)

    def _row(self, ip: str) -> TrafficRow:
        events = self._events.get(ip)
        return TrafficRow(
            ip=ip,
            count=len(events) if events else 0,
            bytes=self._totals.get(ip, 0),
            max_count=self._max_count.get(ip, 0),
            max_bytes=self._max_bytes.get(ip, 0),
            port=self._ports.get(ip),
            method=self._methods.get(ip),
        )


def _sort_key(ip: str) -> tuple[int, object]:
    try:
        return (0, int(ipaddress.IPv4Address(ip)))
    except ValueError:
        return (1, ip)
