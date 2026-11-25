from __future__ import annotations

import ipaddress
import socket
import threading
import time
from typing import Callable
from urllib.parse import urlsplit

DEFAULT_DNS_TTL = 300.0


def normalize_host(raw: str) -> str:
    """Приводит IP/URL/домен к хосту: http://vk.ru/x -> vk.ru, vk.ru:80 -> vk.ru."""

    value = (raw or "").strip()
    if not value:
        return ""

    if "://" in value:
        try:
            host = urlsplit(value).hostname or ""
        except ValueError:
            host = ""
    else:
        host = value.split("/", 1)[0]

    # Поддержка формы host:port. IPv6-адреса в квадратных скобках оставляем как есть.
    if host.startswith("["):
        closing = host.find("]")
        if closing != -1:
            return host[1:closing].strip()
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]

    return host.strip()


def is_ipv4(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 4
    except ValueError:
        return False


class Resolver:
    """Резолвинг доменов в IPv4"""

    def __init__(
        self,
        ttl: float = DEFAULT_DNS_TTL,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[float, tuple[str, ...]]] = {}

    def resolve_ipv4(self, raw: str) -> list[str]:
        host = normalize_host(raw)
        if not host:
            return []

        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            address = None

        if address is not None:
            return [str(address)] if address.version == 4 else []

        now = self._clock()
        with self._lock:
            cached = self._cache.get(host)
            if cached is not None and now - cached[0] < self._ttl:
                return list(cached[1])

        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        except OSError:
            addresses: tuple[str, ...] = ()
        else:
            unique: list[str] = []
            for info in infos:
                ip = info[4][0]
                if ip not in unique:
                    unique.append(ip)
            addresses = tuple(unique)

        with self._lock:
            self._cache[host] = (now, addresses)
        return list(addresses)

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()
