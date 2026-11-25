from __future__ import annotations

import unittest

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from app.capture import classify_packet, is_incoming


class ClassifyPacketTests(unittest.TestCase):
    def test_http_by_port(self) -> None:
        packet = IP(src="10.0.0.1", dst="127.0.0.1") / TCP(
            sport=54321, dport=80
        )
        result = classify_packet(packet, [80], [], [])
        self.assertIsNotNone(result)
        kind, source, size, port = result
        self.assertEqual(kind, "http")
        self.assertEqual(source, "10.0.0.1")
        self.assertEqual(port, 54321)
        self.assertGreater(size, 0)

    def test_http_by_signature_on_any_port(self) -> None:
        packet = (
            IP(src="10.0.0.2", dst="127.0.0.1")
            / TCP(dport=9999)
            / Raw(load=b"GET / HTTP/1.1\r\n\r\n")
        )
        result = classify_packet(packet, [], [], [])
        self.assertEqual(result[0], "http")

    def test_plain_tcp(self) -> None:
        packet = IP(src="10.0.0.3", dst="127.0.0.1") / TCP(dport=22)
        result = classify_packet(packet, [80], [], [])
        self.assertEqual(result[0], "tcp")

    def test_tcp_port_filter(self) -> None:
        packet = IP(src="10.0.0.4", dst="127.0.0.1") / TCP(dport=9999)
        self.assertIsNone(classify_packet(packet, [], [22], []))

    def test_udp_and_port_filter(self) -> None:
        packet = IP(src="10.0.0.5", dst="127.0.0.1") / UDP(dport=53)
        self.assertEqual(classify_packet(packet, [], [], [53])[0], "udp")
        self.assertIsNone(classify_packet(packet, [], [], [123]))

    def test_icmp_is_classified_without_port(self) -> None:
        packet = IP(src="93.186.225.1", dst="127.0.0.1") / ICMP(type=0)
        result = classify_packet(packet, [], [], [])
        self.assertIsNotNone(result)
        kind, source, _size, port = result
        self.assertEqual(kind, "icmp")
        self.assertEqual(source, "93.186.225.1")
        self.assertIsNone(port)

    def test_empty_port_lists_mean_all_ports(self) -> None:
        tcp = IP(src="10.0.0.6", dst="127.0.0.1") / TCP(sport=12345, dport=54321)
        udp = IP(src="10.0.0.7", dst="127.0.0.1") / UDP(sport=12345, dport=54321)
        self.assertEqual(classify_packet(tcp, [], [], [])[0], "tcp")
        self.assertEqual(classify_packet(udp, [], [], [])[0], "udp")

    def test_incoming_filter(self) -> None:
        local = {"192.168.1.10"}
        incoming = IP(src="93.186.225.1", dst="192.168.1.10") / ICMP(type=0)
        outgoing = IP(src="192.168.1.10", dst="93.186.225.1") / ICMP(type=8)
        self.assertTrue(is_incoming(incoming, local))
        self.assertFalse(is_incoming(outgoing, local))

    def test_non_ip_packet_is_ignored(self) -> None:
        self.assertIsNone(classify_packet(Ether() / Raw(load=b"x"), [80], [], []))


if __name__ == "__main__":
    unittest.main()
