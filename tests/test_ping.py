"""Offline unit tests for the parallel multi-target ping module."""

from __future__ import annotations

import csv
import io
import json
import unittest
from unittest import mock

from ip_identifier import cli, formatter, models, pinger


class FakePingBackend:
    def __init__(self, rtts: list[float | None], name: str = "fake-icmp") -> None:
        self.rtts = rtts
        self.name = name
        self.closed = False

    def probe(self, dest_ip: str, ttl: int, seq: int, timeout_ms: int) -> models.ProbeSample:
        val = self.rtts[(seq - 1) % len(self.rtts)]
        if val is None:
            return models.ProbeSample(seq=seq, status="timeout")
        return models.ProbeSample(seq=seq, ip=dest_ip, rtt_ms=val, status="destination")

    def close(self) -> None:
        self.closed = True


class TestPingMathAndEngine(unittest.TestCase):
    def test_percentile(self) -> None:
        self.assertIsNone(pinger.percentile([], 50))
        self.assertEqual(pinger.percentile([12.0], 95), 12.0)
        self.assertAlmostEqual(pinger.percentile([10.0, 20.0, 30.0, 40.0], 50), 25.0)
        self.assertAlmostEqual(pinger.percentile([10.0, 20.0, 30.0, 40.0], 95), 38.5)

    def test_ping_target_stats_and_geo(self) -> None:
        backend = FakePingBackend([10.0, 20.0, None, 30.0])
        geo = models.IPResult(target="8.8.8.8", query="8.8.8.8", country_code="US", city="Ashburn", asn="AS15169", as_name="GOOGLE")
        res = pinger.ping_target(
            "8.8.8.8",
            count=4,
            interval=0.0,
            backend=backend,
            geo_enricher=lambda ips, **kw: {"8.8.8.8": geo},
        )
        self.assertTrue(res.ok)
        self.assertEqual(res.sent, 4)
        self.assertEqual(res.received, 3)
        self.assertAlmostEqual(res.loss_pct, 25.0)
        self.assertAlmostEqual(res.min_ms, 10.0)
        self.assertAlmostEqual(res.avg_ms, 20.0)
        self.assertAlmostEqual(res.max_ms, 30.0)
        self.assertAlmostEqual(res.jitter_ms, 10.0)
        self.assertAlmostEqual(res.p50_ms, 20.0)
        self.assertEqual(res.geo.country_code, "US")

    def test_ping_falls_back_to_tcp_when_no_backend(self) -> None:
        tcp_ok = models.TcpCheckResult(host="1.1.1.1", ip="1.1.1.1", port=443, reachable=True, rtt_ms=11.5)
        with mock.patch("ip_identifier.pinger.check_tcp_reachability", return_value=tcp_ok):
            res = pinger.ping_target(
                "1.1.1.1",
                count=2,
                interval=0.0,
                do_geo=False,
                backend_selector=lambda v: None,
            )
        self.assertTrue(res.ok)
        self.assertEqual(res.method, "tcp/443 (fallback)")
        self.assertEqual(res.received, 2)

    def test_ping_targets_batch_geo_and_watch(self) -> None:
        b = FakePingBackend([5.0, 9.0])
        seen_enrich: list[list[str]] = []

        def fake_enrich(ips, **kw):
            seen_enrich.append(list(ips))
            return {}

        results = pinger.ping_targets(
            ["8.8.8.8", "1.1.1.1"],
            count=2,
            interval=0.0,
            backend_selector=lambda v: FakePingBackend([5.0, 9.0]),
            geo_enricher=fake_enrich,
        )
        self.assertEqual(len(results), 2)
        self.assertEqual(len(seen_enrich), 1)
        self.assertEqual(seen_enrich[0], ["8.8.8.8", "1.1.1.1"])

        rounds_seen: list[int] = []
        watch_res = pinger.watch_ping(
            ["8.8.8.8"],
            on_round=lambda rs, rnum: rounds_seen.append(rnum),
            count=2,
            interval=0.0,
            do_geo=False,
            backend_selector=lambda v: b,
        )
        self.assertEqual(rounds_seen, [1, 2])
        self.assertEqual(watch_res[0].sent, 2)
        self.assertAlmostEqual(watch_res[0].avg_ms, 7.0)
        self.assertTrue(b.closed)


class TestPingFormatterAndCLI(unittest.TestCase):
    def test_format_ping_table_json_csv(self) -> None:
        res = models.PingTargetResult(
            target="8.8.8.8",
            resolved_ip="8.8.8.8",
            ip_version=4,
            method="win-icmpv4",
            sent=4,
            received=4,
            loss_pct=0.0,
            min_ms=7.0,
            avg_ms=9.5,
            max_ms=12.0,
            jitter_ms=1.5,
            p50_ms=9.5,
            p95_ms=11.8,
            p99_ms=12.0,
            geo=models.IPResult(target="8.8.8.8", query="8.8.8.8", country_code="US", city="Ashburn", asn="AS15169 Google", as_name="GOOGLE"),
        )
        table = formatter.format_ping_table([res], formatter.Palette(enabled=False), show_banner=False)
        self.assertIn("8.8.8.8", table)
        self.assertIn("1/1 target(s) reachable", table)
        self.assertIn("AS15169 GOOGLE", table)

        payload = json.loads(formatter.format_ping_json([res]))
        self.assertEqual(payload["p95_ms"], 11.8)

        rows = list(csv.DictReader(io.StringIO(formatter.format_ping_csv([res]))))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["method"], "win-icmpv4")

    def test_cli_routes_ping_and_exit_codes(self) -> None:
        ok = models.PingTargetResult(target="8.8.8.8", resolved_ip="8.8.8.8", method="win-icmpv4", sent=2, received=2, loss_pct=0.0, avg_ms=8.0)
        fail = models.PingTargetResult(target="bad", error="Could not resolve")

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.ping_targets", return_value=[ok]), mock.patch("sys.stdout", stdout):
            self.assertEqual(cli.main(["ping", "--json", "8.8.8.8"]), 0)
        self.assertEqual(json.loads(stdout.getvalue())["resolved_ip"], "8.8.8.8")

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.ping_targets", return_value=[fail]), mock.patch("sys.stdout", stdout):
            self.assertEqual(cli.ping_main(["--json", "bad"]), 1)

    def test_cli_dash_ping_alias_and_flags(self) -> None:
        ok = models.PingTargetResult(target="google.com", resolved_ip="2404:6800:4013:c00::8b", method="win-icmpv6", sent=2, received=2, loss_pct=0.0, avg_ms=10.0)
        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.watch_ping", return_value=[ok]) as watch_mock, mock.patch("sys.stdout", stdout):
            self.assertEqual(cli.main(["-ping", "-t", "-6", "google.com"]), 0)
        self.assertIsNone(watch_mock.call_args.kwargs["count"])
        self.assertEqual(watch_mock.call_args.kwargs["family"], __import__("socket").AF_INET6)
        self.assertIn("2404:6800:4013:c00::8b", stdout.getvalue())

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.ping_targets", return_value=[ok]) as ping_mock, mock.patch("sys.stdout", stdout):
            self.assertEqual(cli.main(["-ping", "-4", "google.com"]), 0)
        self.assertEqual(ping_mock.call_args.kwargs["family"], __import__("socket").AF_INET)


if __name__ == "__main__":
    unittest.main()
