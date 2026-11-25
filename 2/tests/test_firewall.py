from __future__ import annotations

import subprocess
import unittest

from app.firewall import Firewall, FirewallError


class FirewallTests(unittest.TestCase):
    def test_dry_run_records_commands(self) -> None:
        firewall = Firewall(dry_run=True)
        firewall.block("10.0.0.1")
        firewall.block("10.0.0.1")
        self.assertTrue(firewall.is_blocked("10.0.0.1"))
        self.assertTrue(firewall.unblock("10.0.0.1"))

        self.assertEqual(
            firewall.commands,
            [("block", "10.0.0.1"), ("block", "10.0.0.1"), ("unblock", "10.0.0.1")],
        )

    def test_invalid_ip_is_rejected(self) -> None:
        firewall = Firewall(dry_run=True)
        with self.assertRaises(FirewallError):
            firewall.block("not-an-ip")
        with self.assertRaises(FirewallError):
            firewall.block("::1")

    def test_block_builds_iptables_input_rule(self) -> None:
        calls: list[list[str]] = []

        def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(command))
            code = 1 if "-C" in command else 0
            return subprocess.CompletedProcess(command, code, "", "")

        firewall = Firewall(runner=runner)
        firewall.block("10.0.0.1")

        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0][:2], ["iptables", "-w"])
        self.assertIn("-C", calls[0])
        self.assertIn("-I", calls[1])
        self.assertIn("INPUT", calls[1])
        self.assertIn("10.0.0.1", calls[1])
        self.assertIn("DROP", calls[1])

    def test_unblock_is_noop_when_rule_missing(self) -> None:
        calls: list[list[str]] = []

        def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(list(command))
            return subprocess.CompletedProcess(command, 1, "", "")

        firewall = Firewall(runner=runner)
        self.assertFalse(firewall.unblock("10.0.0.1"))
        self.assertEqual(len(calls), 1)

    def test_iptables_failure_raises(self) -> None:
        def runner(command: list[str]) -> subprocess.CompletedProcess[str]:
            code = 1 if "-C" in command else 2
            return subprocess.CompletedProcess(command, code, "", "permission denied")

        firewall = Firewall(runner=runner)
        with self.assertRaises(FirewallError):
            firewall.block("10.0.0.1")


if __name__ == "__main__":
    unittest.main()
