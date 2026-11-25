from __future__ import annotations

import unittest
from typing import Callable

from app.config import AppConfig
from app.controller import TrafficController
from app.firewall import Firewall
from app.resolver import Resolver


class FakeCapture:
    def __init__(
        self,
        on_packet: Callable[[str, str, int, int | None], None],
        on_error: Callable[[Exception], None],
    ) -> None:
        self.on_packet = on_packet
        self.on_error = on_error
        self.started = False
        self.stopped = False

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True


class ControllerTests(unittest.TestCase):
    def make_controller(self) -> tuple[TrafficController, Firewall, list[FakeCapture]]:
        captures: list[FakeCapture] = []

        def factory(
            on_packet: Callable[[str, str, int, int | None], None],
            on_error: Callable[[Exception], None],
        ) -> FakeCapture:
            capture = FakeCapture(on_packet, on_error)
            captures.append(capture)
            return capture

        firewall = Firewall(dry_run=True)
        controller = TrafficController(
            AppConfig(),
            resolver=Resolver(),
            firewall=firewall,
            capture_factory=factory,
        )
        return controller, firewall, captures

    def test_start_stop_and_packet_counting(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.set_limits(count=2, size_mb=10, window_seconds=5)
        controller.start()

        self.assertTrue(controller.running)
        self.assertTrue(captures[-1].started)

        capture = captures[-1]
        for _ in range(3):
            capture.on_packet("tcp", "10.0.0.1", 1000)

        received = controller.received_rows()
        self.assertEqual(received[0].ip, "10.0.0.1")
        self.assertEqual(received[0].count, 3)
        suspicious = controller.suspicious_rows()
        self.assertEqual(len(suspicious), 1)
        self.assertEqual(suspicious[0].max_count, 3)

        controller.stop_capture()
        self.assertTrue(capture.stopped)
        self.assertFalse(controller.running)

    def test_block_and_unblock(self) -> None:
        controller, firewall, captures = self.make_controller()
        controller.set_limits(count=1, size_mb=10, window_seconds=5)
        controller.start()
        capture = captures[-1]
        capture.on_packet("tcp", "10.0.0.2", 500)
        capture.on_packet("tcp", "10.0.0.2", 500)

        self.assertTrue(controller.block("10.0.0.2"))
        self.assertEqual(firewall.commands, [("block", "10.0.0.2")])
        self.assertEqual(controller.received_rows(), [])
        self.assertEqual(controller.suspicious_rows(), [])
        blocked = controller.blocked_rows()
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0].max_count, 2)
        self.assertEqual(blocked[0].max_bytes, 1000)

        # Пакеты заблокированного IP больше не учитываются.
        capture.on_packet("tcp", "10.0.0.2", 500)
        self.assertEqual(controller.received_rows(), [])

        self.assertTrue(controller.unblock("10.0.0.2"))
        self.assertEqual(firewall.commands[-1], ("unblock", "10.0.0.2"))
        self.assertEqual(controller.blocked_rows(), [])
        received = controller.received_rows()
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].count, 0)

    def test_restart_releases_blocks_and_clears_session(self) -> None:
        controller, firewall, captures = self.make_controller()
        controller.set_limits(count=1, size_mb=10, window_seconds=5)
        controller.start()
        captures[-1].on_packet("tcp", "10.0.0.3", 100)
        captures[-1].on_packet("tcp", "10.0.0.3", 100)
        controller.block("10.0.0.3")

        controller.start()
        self.assertIn(("unblock", "10.0.0.3"), firewall.commands)
        self.assertEqual(controller.blocked_rows(), [])
        self.assertEqual(controller.received_rows(), [])
        self.assertEqual(len(captures), 2)

    def test_protocol_selection_filters_packets(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.start()
        controller.set_protocols({"udp"})
        capture = captures[-1]

        capture.on_packet("tcp", "10.0.0.4", 100)
        capture.on_packet("http", "10.0.0.5", 100)
        capture.on_packet("udp", "10.0.0.6", 100)

        ips = {row.ip for row in controller.received_rows()}
        self.assertEqual(ips, {"10.0.0.6"})

    def test_http_counts_as_tcp_when_http_unchecked(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.start()
        controller.set_protocols({"tcp"})
        captures[-1].on_packet("http", "10.0.0.7", 100)

        self.assertEqual(len(controller.received_rows()), 1)

    def test_icmp_selection_and_source_port(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.start()
        capture = captures[-1]

        capture.on_packet("icmp", "10.0.0.9", 64, None)
        capture.on_packet("tcp", "10.0.0.10", 100, 443)

        rows = {row.ip: row for row in controller.received_rows()}
        self.assertIn("10.0.0.9", rows)
        self.assertIsNone(rows["10.0.0.9"].port)
        self.assertEqual(rows["10.0.0.9"].method, "icmp")
        self.assertEqual(rows["10.0.0.10"].port, 443)
        self.assertEqual(rows["10.0.0.10"].method, "tcp")

        controller.set_protocols({"tcp"})
        capture.on_packet("icmp", "10.0.0.11", 64, None)
        self.assertNotIn("10.0.0.11", {row.ip for row in controller.received_rows()})

    def test_block_saves_source_port(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.start()
        captures[-1].on_packet("tcp", "10.0.0.12", 100, 8080)

        self.assertTrue(controller.block("10.0.0.12"))
        entry = controller.blocked_rows()[0]
        self.assertEqual(entry.port, 8080)
        self.assertEqual(entry.method, "tcp")

    def test_whitelisted_ip_never_becomes_suspicious(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.set_limits(count=1, size_mb=10, window_seconds=5)
        controller.set_whitelist(["10.0.0.8"])
        controller.start()
        capture = captures[-1]

        capture.on_packet("tcp", "10.0.0.8", 100)
        capture.on_packet("tcp", "10.0.0.8", 100)

        self.assertEqual(controller.suspicious_rows(), [])
        self.assertEqual(len(controller.received_rows()), 1)

        self.assertTrue(controller.remove_whitelist("10.0.0.8"))
        capture.on_packet("tcp", "10.0.0.8", 100)
        self.assertEqual(len(controller.suspicious_rows()), 1)

    def test_shutdown_stops_capture(self) -> None:
        controller, _firewall, captures = self.make_controller()
        controller.start()
        controller.shutdown()
        self.assertTrue(captures[-1].stopped)
        self.assertFalse(controller.running)


if __name__ == "__main__":
    unittest.main()
