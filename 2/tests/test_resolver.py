from __future__ import annotations

import unittest
from unittest.mock import patch

from app.resolver import Resolver, normalize_host


class MutableClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class NormalizeHostTests(unittest.TestCase):
    def test_plain_values(self) -> None:
        self.assertEqual(normalize_host(" 192.168.0.1 "), "192.168.0.1")
        self.assertEqual(normalize_host("vk.ru"), "vk.ru")
        self.assertEqual(normalize_host(""), "")

    def test_url_values(self) -> None:
        self.assertEqual(normalize_host("http://vk.ru/path?q=1"), "vk.ru")
        self.assertEqual(normalize_host("https://example.com:8443/"), "example.com")
        self.assertEqual(normalize_host("vk.ru:80"), "vk.ru")
        self.assertEqual(normalize_host("192.168.0.1:8080"), "192.168.0.1")
        self.assertEqual(normalize_host("vk.ru/path"), "vk.ru")


class ResolverTests(unittest.TestCase):
    def test_numeric_ipv4_needs_no_dns(self) -> None:
        resolver = Resolver()
        with patch("app.resolver.socket.getaddrinfo") as getaddrinfo:
            self.assertEqual(resolver.resolve_ipv4("10.0.0.1"), ["10.0.0.1"])
            getaddrinfo.assert_not_called()

    def test_ipv6_is_not_supported(self) -> None:
        resolver = Resolver()
        self.assertEqual(resolver.resolve_ipv4("::1"), [])

    def test_domain_resolution_and_cache(self) -> None:
        clock = MutableClock()
        resolver = Resolver(ttl=10, clock=clock)
        answers = [
            (2, 1, 6, "", ("1.2.3.4", 0)),
            (2, 1, 6, "", ("1.2.3.5", 0)),
            (2, 1, 6, "", ("1.2.3.4", 0)),
        ]
        with patch(
            "app.resolver.socket.getaddrinfo", return_value=answers
        ) as getaddrinfo:
            first = resolver.resolve_ipv4("http://vk.ru/path")
            second = resolver.resolve_ipv4("vk.ru")
            self.assertEqual(first, ["1.2.3.4", "1.2.3.5"])
            self.assertEqual(second, first)
            self.assertEqual(getaddrinfo.call_count, 1)

            clock.now = 11
            resolver.resolve_ipv4("vk.ru")
            self.assertEqual(getaddrinfo.call_count, 2)

    def test_failed_resolution_is_empty_and_cached(self) -> None:
        resolver = Resolver()
        with patch(
            "app.resolver.socket.getaddrinfo", side_effect=OSError("no dns")
        ) as getaddrinfo:
            self.assertEqual(resolver.resolve_ipv4("invalid.local"), [])
            self.assertEqual(resolver.resolve_ipv4("invalid.local"), [])
            self.assertEqual(getaddrinfo.call_count, 1)


if __name__ == "__main__":
    unittest.main()
