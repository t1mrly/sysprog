from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app.config import AppConfig, ConfigError


class ConfigTests(unittest.TestCase):
    def test_missing_file_uses_defaults(self) -> None:
        config = AppConfig.load(Path("/definitely/missing/config.json"))
        self.assertEqual(config.limits.count, 100)
        self.assertEqual(config.network.interface, "any")
        self.assertEqual(config.network.protocols, ["udp", "tcp", "http", "icmp"])
        self.assertEqual(config.network.http_ports, [])

    def test_loads_values(self) -> None:
        raw = {
            "network": {
                "interface": "eth0",
                "protocols": ["udp", "http"],
                "http_ports": [80],
                "tcp_ports": [22],
                "udp_ports": [53],
            },
            "limits": {"count": 5, "size_mb": 1.5, "window_seconds": 2},
            "ui": {"refresh_ms": 250},
            "whitelist": [" 10.0.0.1 ", "vk.ru"],
        }
        config = self._load(raw)
        self.assertEqual(config.network.interface, "eth0")
        self.assertEqual(config.network.protocols, ["udp", "http"])
        self.assertEqual(config.network.http_ports, [80])
        self.assertEqual(config.limits.count, 5)
        self.assertEqual(config.limits.size_mb, 1.5)
        self.assertEqual(config.limits.window_seconds, 2)
        self.assertEqual(config.ui.refresh_ms, 250)
        self.assertEqual(config.whitelist, ["10.0.0.1", "vk.ru"])

    def test_invalid_json_raises(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ConfigError):
                AppConfig.load(path)

    def test_unknown_protocol_raises(self) -> None:
        with self.assertRaises(ConfigError):
            self._load({"network": {"protocols": ["sctp"]}})

    def test_empty_protocols_raises(self) -> None:
        with self.assertRaises(ConfigError):
            self._load({"network": {"protocols": []}})

    def test_negative_limit_raises(self) -> None:
        with self.assertRaises(ConfigError):
            self._load({"limits": {"count": -1}})

    def test_invalid_port_raises(self) -> None:
        with self.assertRaises(ConfigError):
            self._load({"network": {"http_ports": [70000]}})

    def test_wrong_whitelist_type_raises(self) -> None:
        with self.assertRaises(ConfigError):
            self._load({"whitelist": "10.0.0.1"})

    def _load(self, raw: dict) -> AppConfig:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            return AppConfig.load(path)


if __name__ == "__main__":
    unittest.main()
