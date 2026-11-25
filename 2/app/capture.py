from __future__ import annotations

import socket
import sys
import threading
from typing import Callable

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.packet import Packet

from .config import NetworkConfig

HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PRI ",  # HTTP/2 connection preface
)

PacketResult = tuple[str, str, int, int | None]
OnPacket = Callable[[str, str, int, int | None], None]
OnError = Callable[[Exception], None]


class CaptureError(RuntimeError):
    """Не удалось запустить или остановить захват пакетов"""


def classify_packet(
    packet: Packet,
    http_ports: list[int],
    tcp_ports: list[int],
    udp_ports: list[int],
) -> PacketResult | None:
    """Классифицирует пакет: (kind, source_ip, size, source_port) или None"""

    if IP not in packet:
        return None

    ip_layer = packet[IP]
    source = str(ip_layer.src)
    size = len(packet)
    http_port_set = set(http_ports)
    tcp_port_set = set(tcp_ports)
    udp_port_set = set(udp_ports)

    if ICMP in packet:
        # У ICMP нет портов, поэтому source_port отсутствует.
        return "icmp", source, size, None

    if UDP in packet:
        udp = packet[UDP]
        if udp_port_set and not _ports_match(udp.sport, udp.dport, udp_port_set):
            return None
        return "udp", source, size, int(udp.sport)

    if TCP in packet:
        tcp = packet[TCP]
        if _is_http(packet, tcp, http_port_set):
            return "http", source, size, int(tcp.sport)
        if tcp_port_set and not _ports_match(tcp.sport, tcp.dport, tcp_port_set):
            return None
        return "tcp", source, size, int(tcp.sport)

    return None


def local_ipv4_addresses() -> set[str]:
    """Собирает IPv4-адреса локальных интерфейсов для фильтра входящих пакетов."""

    addresses: set[str] = {"127.0.0.1"}
    try:
        from scapy.all import get_if_addr, get_if_list

        for interface in get_if_list():
            try:
                address = get_if_addr(interface)
            except Exception:  # pragma: no cover - зависит от платформы
                continue
            if address and address != "0.0.0.0":
                addresses.add(address)
    except Exception:  # pragma: no cover - Scapy недоступен
        pass

    try:
        for info in socket.getaddrinfo(
            socket.gethostname(), None, socket.AF_INET, socket.SOCK_STREAM
        ):
            addresses.add(info[4][0])
    except OSError:  # pragma: no cover - зависит от окружения
        pass
    return addresses


def is_incoming(packet: Packet, local_ips: set[str]) -> bool:
    """Проверяет, что пакет пришёл извне на один из локальных IPv4-адресов."""

    if IP not in packet:
        return False
    if not local_ips:
        # Если локальные адреса определить не удалось, не теряем трафик.
        return True
    ip_layer = packet[IP]
    return str(ip_layer.dst) in local_ips and str(ip_layer.src) not in local_ips


def _ports_match(sport: int, dport: int, ports: set[int]) -> bool:
    return sport in ports or dport in ports


def _is_http(packet: Packet, tcp: object, http_ports: set[int]) -> bool:
    sport = getattr(tcp, "sport", None)
    dport = getattr(tcp, "dport", None)
    if http_ports and (sport in http_ports or dport in http_ports):
        return True

    try:
        payload = bytes(packet[TCP].payload)
    except Exception:  # pragma: no cover - защита от нестандартных пакетов
        return False
    return payload.startswith(HTTP_METHODS)


class PacketCapture:
    """Обёртка над Scapy AsyncSniffer"""

    def __init__(
        self,
        config: NetworkConfig,
        on_packet: OnPacket,
        on_error: OnError | None = None,
    ) -> None:
        self._config = config
        self._on_packet = on_packet
        self._on_error = on_error
        self._sniffer = None
        self._local_ips: set[str] = set()

    @property
    def running(self) -> bool:
        return self._sniffer is not None

    def start(self) -> None:
        if self._sniffer is not None:
            return

        self._local_ips = local_ipv4_addresses()

        try:
            from scapy.all import AsyncSniffer, get_if_list
        except ImportError as exc:  # pragma: no cover - зависит от окружения
            raise CaptureError(
                "Scapy не установлен. Установите зависимости из requirements.txt"
            ) from exc

        interface = self._config.interface.strip()
        if interface.lower() in ("any", "*", "all"):
            # iface=None в Scapy означает интерфейс по умолчанию, а не все.
            interfaces = [name for name in get_if_list() if name]
            interface = interfaces or None  # type: ignore[assignment]

        started = threading.Event()
        try:
            sniffer = AsyncSniffer(
                iface=interface,
                prn=self._handle,
                store=False,
                started_callback=started.set,
            )
            sniffer.start()
        except Exception as exc:
            raise CaptureError(f"Не удалось начать захват трафика: {exc}") from exc

        # AsyncSniffer скрывает ошибки открытия сокетов в фоновом потоке,
        # поэтому ждём подтверждения, что захват действительно стартовал.
        if not started.wait(timeout=2.0):
            error = getattr(sniffer, "exception", None)
            if error is not None:
                raise CaptureError(f"Не удалось начать захват трафика: {error}")
            raise CaptureError(
                "Не удалось подтвердить запуск захвата. "
                "Проверьте интерфейс в config.json и права root."
            )

        self._sniffer = sniffer

    def stop(self) -> None:
        sniffer = self._sniffer
        self._sniffer = None
        if sniffer is None:
            return
        try:
            sniffer.stop()
        except Exception as exc:  # pragma: no cover - зависит от состояния sniffer
            _report_error(self._on_error, exc)

    def _handle(self, packet: Packet) -> None:
        try:
            if not is_incoming(packet, self._local_ips):
                return
            result = classify_packet(
                packet,
                self._config.http_ports,
                self._config.tcp_ports,
                self._config.udp_ports,
            )
            if result is not None:
                self._on_packet(*result)
        except Exception as exc:
            # Исключение не должно убивать поток захвата.
            _report_error(self._on_error, exc)


def _report_error(handler: OnError | None, exc: Exception) -> None:
    if handler is not None:
        handler(exc)
    else:
        print(f"Ошибка обработки пакета: {exc}", file=sys.stderr)
