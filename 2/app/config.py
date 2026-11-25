from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

VALID_PROTOCOLS = ("udp", "tcp", "http", "icmp")
# Пустой список означает, что HTTP определяется только по содержимому payload.
DEFAULT_HTTP_PORTS: list[int] = []


class ConfigError(ValueError):
    """Ошибка чтения или валидации config.json."""


@dataclass
class NetworkConfig:
    interface: str = "any"
    protocols: list[str] = field(default_factory=lambda: list(VALID_PROTOCOLS))
    http_ports: list[int] = field(default_factory=lambda: list(DEFAULT_HTTP_PORTS))
    tcp_ports: list[int] = field(default_factory=list)
    udp_ports: list[int] = field(default_factory=list)


@dataclass
class LimitsConfig:
    count: int = 100
    size_mb: float = 10.0
    window_seconds: float = 5.0


@dataclass
class UiConfig:
    refresh_ms: int = 400


@dataclass
class AppConfig:
    network: NetworkConfig = field(default_factory=NetworkConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    ui: UiConfig = field(default_factory=UiConfig)
    whitelist: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path | None) -> "AppConfig":
        """Загружает конфиг. Отсутствующий файл означает настройки по умолчанию"""

        if path is None:
            return cls()

        config_path = Path(path)
        if not config_path.exists():
            return cls()

        try:
            with config_path.open("r", encoding="utf-8") as handle:
                raw = json.load(handle)
        except OSError as exc:
            raise ConfigError(f"Не удалось прочитать {config_path}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Некорректный JSON в {config_path}: {exc}") from exc

        if not isinstance(raw, dict):
            raise ConfigError("Корневой элемент config.json должен быть объектом")

        network_raw = _object(raw.get("network"), "network")
        limits_raw = _object(raw.get("limits"), "limits")
        ui_raw = _object(raw.get("ui"), "ui")

        protocols_raw = network_raw.get("protocols", list(VALID_PROTOCOLS))
        if not isinstance(protocols_raw, list):
            raise ConfigError("network.protocols должен быть списком")
        protocols: list[str] = []
        for item in protocols_raw:
            if not isinstance(item, str) or item.lower() not in VALID_PROTOCOLS:
                raise ConfigError(
                    f"Неизвестный протокол в network.protocols: {item!r}. "
                    f"Допустимо: {', '.join(VALID_PROTOCOLS)}"
                )
            protocol = item.lower()
            if protocol not in protocols:
                protocols.append(protocol)
        if not protocols:
            raise ConfigError("network.protocols не может быть пустым")

        interface = network_raw.get("interface", "any")
        if not isinstance(interface, str) or not interface.strip():
            raise ConfigError("network.interface должен быть непустой строкой")

        whitelist_raw = raw.get("whitelist", [])
        if not isinstance(whitelist_raw, list):
            raise ConfigError("whitelist должен быть списком")
        whitelist: list[str] = []
        for item in whitelist_raw:
            if not isinstance(item, str):
                raise ConfigError("Элементы whitelist должны быть строками")
            value = item.strip()
            if value:
                whitelist.append(value)

        return cls(
            network=NetworkConfig(
                interface=interface.strip(),
                protocols=protocols,
                http_ports=_port_list(
                    network_raw.get("http_ports"), DEFAULT_HTTP_PORTS, "network.http_ports"
                ),
                tcp_ports=_port_list(network_raw.get("tcp_ports"), [], "network.tcp_ports"),
                udp_ports=_port_list(network_raw.get("udp_ports"), [], "network.udp_ports"),
            ),
            limits=LimitsConfig(
                count=_positive_int(limits_raw.get("count", 100), "limits.count"),
                size_mb=_positive_float(limits_raw.get("size_mb", 10.0), "limits.size_mb"),
                window_seconds=_positive_float(
                    limits_raw.get("window_seconds", 5.0), "limits.window_seconds"
                ),
            ),
            ui=UiConfig(
                refresh_ms=_positive_int(ui_raw.get("refresh_ms", 400), "ui.refresh_ms")
            ),
            whitelist=whitelist,
        )


def _object(value: Any, name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{name} должен быть объектом")
    return value


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} должен быть целым числом")
    if value <= 0:
        raise ConfigError(f"{name} должен быть больше нуля")
    return value


def _positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} должен быть числом")
    result = float(value)
    if result <= 0:
        raise ConfigError(f"{name} должен быть больше нуля")
    return result


def _port_list(value: Any, default: list[int], name: str) -> list[int]:
    if value is None:
        return list(default)
    if not isinstance(value, list):
        raise ConfigError(f"{name} должен быть списком")
    result: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int):
            raise ConfigError(f"{name} должен содержать целые числа")
        if not 0 <= item <= 65535:
            raise ConfigError(f"{name}: порт {item} вне диапазона 0..65535")
        if item not in result:
            result.append(item)
    return result
