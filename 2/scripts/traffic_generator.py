#!/usr/bin/env python3
"""Генератор тестового трафика для демонстрации работы приложения"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time

from scapy.all import IP, TCP, UDP, Raw, send

# Максимальный payload одного IPv4-пакета: 65535 - IP-заголовок - заголовок
# транспортного протокола. Для HTTP оставляем запас под строки запроса.
MAX_PAYLOAD = {"udp": 65507, "tcp": 65495, "http": 65000}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Генератор трафика для демо")
    parser.add_argument(
        "--sources",
        default="10.0.0.1,10.0.0.2,10.0.0.3",
        help="список source IP через запятую",
    )
    parser.add_argument("--dst", default="127.0.0.1", help="destination IP")
    parser.add_argument(
        "--protocol",
        choices=("udp", "tcp", "http"),
        default="http",
        help="тип трафика",
    )
    parser.add_argument("--dport", type=int, default=None, help="destination port")
    parser.add_argument("--count", type=int, default=300, help="число пакетов")
    parser.add_argument(
        "--size",
        type=int,
        default=1200,
        help="размер полезной нагрузки каждого пакета в байтах",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=0.01,
        help="пауза между пакетами в секундах",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    sources = [item.strip() for item in args.sources.split(",") if item.strip()]
    if not sources:
        print("Список source IP пуст", file=sys.stderr)
        return 2
    if args.count <= 0 or args.size < 0:
        print("--count должен быть > 0, --size >= 0", file=sys.stderr)
        return 2
    max_size = MAX_PAYLOAD[args.protocol]
    if args.size > max_size:
        print(
            f"--size {args.size} слишком велик для одного IPv4-пакета "
            f"({args.protocol.upper()}): максимум {max_size} байт",
            file=sys.stderr,
        )
        return 2
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(
            "Внимание: для отправки сырых пакетов обычно нужен root (sudo).",
            file=sys.stderr,
        )

    default_ports = {"udp": 9999, "tcp": 9999, "http": 80}
    dport = args.dport or default_ports[args.protocol]
    payload_tail = b"x" * args.size

    print(
        f"Отправка {args.count} пакетов {args.protocol.upper()} "
        f"на {args.dst}:{dport} от {', '.join(sources)}"
    )

    for index in range(args.count):
        source = sources[index % len(sources)]
        sport = random.randint(20000, 60000)

        if args.protocol == "udp":
            packet = IP(src=source, dst=args.dst) / UDP(
                sport=sport, dport=dport
            ) / Raw(load=payload_tail)
        elif args.protocol == "tcp":
            packet = IP(src=source, dst=args.dst) / TCP(
                sport=sport, dport=dport, flags="PA"
            ) / Raw(load=payload_tail)
        else:
            body = (
                b"GET / HTTP/1.1\r\n"
                b"Host: demo.local\r\n"
                b"User-Agent: sysprog-traffic-generator\r\n\r\n"
                + payload_tail
            )
            packet = IP(src=source, dst=args.dst) / TCP(
                sport=sport, dport=dport, flags="PA"
            ) / Raw(load=body)

        send(packet, verbose=False)
        if args.interval > 0:
            time.sleep(args.interval)

    print("Готово.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
