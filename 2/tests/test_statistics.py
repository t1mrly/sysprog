from __future__ import annotations

import unittest

from app.statistics import TrafficStore


class MutableClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TrafficStoreTests(unittest.TestCase):
    def make_store(
        self,
        count_limit: int = 100,
        size_limit_bytes: int = 10 * 1024 * 1024,
    ) -> tuple[TrafficStore, MutableClock]:
        clock = MutableClock()
        store = TrafficStore(
            window_seconds=5,
            count_limit=count_limit,
            size_limit_bytes=size_limit_bytes,
            clock=clock,
        )
        return store, clock

    def test_window_expiry_keeps_known_ip(self) -> None:
        store, clock = self.make_store()
        store.record("10.0.0.1", 100, now=clock.now)
        clock.advance(6)

        rows = store.snapshot(now=clock.now)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].ip, "10.0.0.1")
        self.assertEqual(rows[0].count, 0)
        self.assertEqual(rows[0].bytes, 0)

    def test_window_keeps_recent_events_only(self) -> None:
        store, clock = self.make_store()
        store.record("10.0.0.1", 100, now=0)
        store.record("10.0.0.1", 200, now=4)

        row = store.snapshot(now=6)[0]
        self.assertEqual(row.count, 1)
        self.assertEqual(row.bytes, 200)

    def test_count_threshold_is_strict_and_sticky(self) -> None:
        store, clock = self.make_store(count_limit=2)
        store.record("10.0.0.1", 10, now=0)
        store.record("10.0.0.1", 10, now=0)
        self.assertEqual(store.suspicious_snapshot(now=0), [])

        store.record("10.0.0.1", 10, now=0)
        suspicious = store.suspicious_snapshot(now=0)
        self.assertEqual(len(suspicious), 1)
        self.assertEqual(suspicious[0].max_count, 3)

        clock.advance(10)
        self.assertEqual(len(store.suspicious_snapshot(now=clock.now)), 1)

    def test_size_threshold(self) -> None:
        store, _clock = self.make_store(count_limit=1000, size_limit_bytes=1000)
        store.record("10.0.0.1", 500, now=0)
        store.record("10.0.0.1", 500, now=0)
        self.assertEqual(store.suspicious_snapshot(now=0), [])

        store.record("10.0.0.1", 1, now=0)
        self.assertEqual(len(store.suspicious_snapshot(now=0)), 1)

    def test_historical_maxima_are_kept(self) -> None:
        store, clock = self.make_store(count_limit=1000)
        store.record("10.0.0.1", 10, now=0)
        store.record("10.0.0.1", 20, now=1)
        clock.advance(20)

        row = store.snapshot(now=clock.now)[0]
        self.assertEqual(row.count, 0)
        self.assertEqual(row.max_count, 2)
        self.assertEqual(row.max_bytes, 30)

    def test_last_source_port_is_saved(self) -> None:
        store, _clock = self.make_store()
        store.record("10.0.0.1", 10, port=443, now=0)
        self.assertEqual(store.last_port("10.0.0.1"), 443)
        self.assertEqual(store.snapshot(now=0)[0].port, 443)

        store.record("10.0.0.1", 10, port=None, now=1)
        self.assertIsNone(store.last_port("10.0.0.1"))
        self.assertIsNone(store.snapshot(now=1)[0].port)

    def test_last_method_is_saved(self) -> None:
        store, _clock = self.make_store()
        store.record("10.0.0.1", 10, port=443, method="tcp", now=0)
        self.assertEqual(store.last_method("10.0.0.1"), "tcp")
        self.assertEqual(store.snapshot(now=0)[0].method, "tcp")

        store.record("10.0.0.1", 10, port=None, method="icmp", now=1)
        self.assertEqual(store.last_method("10.0.0.1"), "icmp")
        self.assertEqual(store.snapshot(now=1)[0].method, "icmp")

    def test_unblock_clears_source_port_and_method(self) -> None:
        store, _clock = self.make_store()
        store.record("10.0.0.1", 10, port=8080, method="tcp", now=0)
        store.mark_blocked("10.0.0.1")
        store.unblock("10.0.0.1")

        row = store.snapshot(now=0)[0]
        self.assertIsNone(row.port)
        self.assertIsNone(row.method)

    def test_whitelist_excludes_from_suspicious_only(self) -> None:
        store, _clock = self.make_store(count_limit=1)
        store.set_whitelist({"10.0.0.1"})
        store.record("10.0.0.1", 100, now=0)
        store.record("10.0.0.1", 100, now=0)

        self.assertEqual(store.suspicious_snapshot(now=0), [])
        received = store.snapshot(now=0)
        self.assertEqual(received[0].count, 2)

    def test_whitelisting_removes_existing_suspicious(self) -> None:
        store, _clock = self.make_store(count_limit=1)
        store.record("10.0.0.1", 100, now=0)
        store.record("10.0.0.1", 100, now=0)
        self.assertEqual(len(store.suspicious_snapshot(now=0)), 1)

        store.set_whitelist({"10.0.0.1"})
        self.assertEqual(store.suspicious_snapshot(now=0), [])

    def test_blocked_ip_is_hidden_and_ignored(self) -> None:
        store, _clock = self.make_store(count_limit=1)
        store.record("10.0.0.1", 100, now=0)
        store.record("10.0.0.1", 100, now=0)
        max_before = store.maxima("10.0.0.1")

        store.mark_blocked("10.0.0.1")
        store.record("10.0.0.1", 100, now=0)
        self.assertEqual(store.snapshot(now=0), [])
        self.assertEqual(store.suspicious_snapshot(now=0), [])
        self.assertEqual(store.maxima("10.0.0.1"), max_before)

    def test_unblock_returns_zeroed_row(self) -> None:
        store, _clock = self.make_store(count_limit=1)
        store.record("10.0.0.1", 100, now=0)
        store.record("10.0.0.1", 100, now=0)
        store.mark_blocked("10.0.0.1")
        store.unblock("10.0.0.1")

        self.assertEqual(store.suspicious_snapshot(now=0), [])
        received = store.snapshot(now=0)
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0].count, 0)
        self.assertEqual(received[0].max_count, 0)

    def test_reset_clears_session(self) -> None:
        store, _clock = self.make_store(count_limit=1)
        store.record("10.0.0.1", 100, now=0)
        store.record("10.0.0.1", 100, now=0)
        store.mark_blocked("10.0.0.1")

        store.reset()
        self.assertEqual(store.snapshot(now=0), [])
        self.assertEqual(store.suspicious_snapshot(now=0), [])

    def test_configure_changes_window(self) -> None:
        store, clock = self.make_store()
        store.record("10.0.0.1", 100, now=0)
        store.configure(window_seconds=1)
        clock.advance(2)

        self.assertEqual(store.snapshot(now=clock.now)[0].count, 0)


if __name__ == "__main__":
    unittest.main()
