from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TrafficRow:
    """Строка списка IP с текущими и историческими счётчиками"""

    ip: str
    count: int
    bytes: int
    max_count: int
    max_bytes: int
    port: int | None = None
    method: str | None = None


@dataclass(frozen=True)
class BlockedEntry:
    """Заблокированный IP и его максимумы на момент блокировки"""

    ip: str
    max_count: int
    max_bytes: int
    port: int | None = None
    method: str | None = None
