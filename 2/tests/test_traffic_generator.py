from __future__ import annotations

import unittest

from scripts.traffic_generator import main


class TrafficGeneratorTests(unittest.TestCase):
    def test_oversized_udp_payload_is_rejected(self) -> None:
        self.assertEqual(
            main(
                [
                    "--protocol",
                    "udp",
                    "--count",
                    "1",
                    "--size",
                    "200000",
                ]
            ),
            2,
        )

    def test_oversized_tcp_payload_is_rejected(self) -> None:
        self.assertEqual(
            main(
                [
                    "--protocol",
                    "tcp",
                    "--count",
                    "1",
                    "--size",
                    "70000",
                ]
            ),
            2,
        )


if __name__ == "__main__":
    unittest.main()
