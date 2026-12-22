"""Offline unit tests for the cross-platform traceroute engine."""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ip_identifier import cli, formatter, models, tracer


class FakeBackend:
    """Deterministic in-memory ProbeBackend for unit tests."""

    def __init__(self, script: dict[int, list[models.ProbeSample]], name: str = "fake-icmp") -> None:
        self.script = script
        self.name = name
        self.calls: list[tuple[str, int, int]] = []
        self.closed = False

    def probe(self, dest_ip: str, ttl: int, seq: int, timeout_ms: int) -> models.ProbeSample:
        self.calls.append((dest_ip, ttl, seq))
        samples = self.script.get(ttl, [])
        if not samples:
            return models.ProbeSample(seq=seq, status="timeout")
        idx = (seq - 1) % len(samples)
        s = samples[idx]
        return models.ProbeSample(seq=seq, ip=s.ip, rtt_ms=s.rtt_ms, status=s.status)

    def close(self) -> None:
        self.closed = True


class TestWindowsStructsAndStatus(unittest.TestCase):
    def test_win32_status_mapping(self) -> None:
        self.assertEqual(tracer._map_win32_status(tracer.IP_SUCCESS), "destination")
        self.assertEqual(tracer._map_win32_status(tracer.IP_TTL_EXPIRED_TRANSIT), "reply")
        self.assertEqual(tracer._map_win32_status(tracer.IP_DEST_HOST_UNREACHABLE), "unreachable")
        self.assertEqual(tracer._map_win32_status(tracer.IP_REQ_TIMED_OUT), "timeout")

    @unittest.skipUnless(os.name == "nt", "Windows-only ctypes struct verification")
    def test_windows_ctypes_struct_sizes(self) -> None:
        expected_v4 = 40 if ctypes.sizeof(ctypes.c_void_p) == 8 else 28
        self.assertEqual(ctypes.sizeof(tracer.ICMP_ECHO_REPLY), expected_v4)
        self.assertEqual(ctypes.sizeof(tracer.SOCKADDR_IN6), 28)
        self.assertEqual(ctypes.sizeof(tracer.IPV6_ADDRESS_EX), 26)
        self.assertEqual(ctypes.sizeof(tracer.ICMPV6_ECHO_REPLY), 36)


class TestTracerStatsAndAnomalies(unittest.TestCase):
    def test_compute_jitter(self) -> None:
        self.assertIsNone(tracer.compute_jitter([]))
        self.assertIsNone(tracer.compute_jitter([10.0]))
        self.assertAlmostEqual(tracer.compute_jitter([10.0, 20.0, 15.0]), 7.5)

    def test_build_hop_result_ecmp_and_loss(self) -> None:
        probes = [
            models.ProbeSample(seq=1, ip="203.0.113.1", rtt_ms=10.0, status="reply"),
            models.ProbeSample(seq=2, ip="203.0.113.2", rtt_ms=14.0, status="reply"),
            models.ProbeSample(seq=3, ip="203.0.113.1", rtt_ms=12.0, status="reply"),
            models.ProbeSample(seq=4, status="timeout"),
        ]
        hop = tracer.build_hop_result(3, probes)
        self.assertEqual(hop.sent, 4)
        self.assertEqual(hop.received, 3)
        self.assertAlmostEqual(hop.loss_pct, 25.0)
        self.assertEqual(hop.primary_ip, "203.0.113.1")
        self.assertEqual(hop.ips, ["203.0.113.1", "203.0.113.2"])
        self.assertAlmostEqual(hop.min_ms, 10.0)
        self.assertAlmostEqual(hop.max_ms, 14.0)
        self.assertAlmostEqual(hop.avg_ms, 12.0)
        self.assertAlmostEqual(hop.jitter_ms, 3.0)

    def test_analyze_hops_detects_loop_spike_loss_ecmp(self) -> None:
        hops = [
            models.HopResult(ttl=1, ips=["192.168.1.1"], primary_ip="192.168.1.1", avg_ms=2.0, loss_pct=0.0),
            models.HopResult(ttl=2, ips=["8.8.4.4"], primary_ip="8.8.4.4", avg_ms=10.0, loss_pct=0.0),
            models.HopResult(
                ttl=3,
                ips=["1.1.1.1", "9.9.9.9"],
                primary_ip="1.1.1.1",
                avg_ms=18.0,
                loss_pct=33.3,
            ),
            models.HopResult(ttl=4, ips=["8.8.4.4"], primary_ip="8.8.4.4", avg_ms=85.0, loss_pct=0.0),
        ]
        bottleneck, loops = tracer.analyze_hops(hops)
        self.assertEqual(bottleneck, 4)
        self.assertEqual(len(loops), 1)
        self.assertEqual(loops[0]["ip"], "8.8.4.4")
        self.assertEqual(loops[0]["ttls"], [2, 4])
        self.assertIn("ecmp", hops[2].anomalies)
        self.assertIn("loss", hops[2].anomalies)
        self.assertIn("loop", hops[1].anomalies)
        self.assertIn("loop", hops[3].anomalies)
        self.assertIn("spike", hops[3].anomalies)


class TestSystemParserAndTraceEngine(unittest.TestCase):
    def test_parse_system_traceroute_mixed_lines(self) -> None:
        sample = (
            "traceroute to 8.8.8.8 (8.8.8.8), 30 hops max\n"
            " 1  192.168.1.1  1.2 ms  1.4 ms  1.3 ms\n"
            " 2  * * *\n"
            " 3  198.51.100.1  12.5 ms  198.51.100.2  14.2 ms  *\n"
            " 4  8.8.8.8  20.1 ms  19.8 ms  20.4 ms\n"
        )
        hops = tracer.parse_system_traceroute(sample, "8.8.8.8")
        self.assertEqual(len(hops), 4)
        self.assertEqual(hops[0].primary_ip, "192.168.1.1")
        self.assertEqual(hops[1].loss_pct, 100.0)
        self.assertEqual(hops[2].ips, ["198.51.100.1", "198.51.100.2"])
        self.assertEqual(hops[3].primary_ip, "8.8.8.8")
        self.assertEqual(hops[3].probes[0].status, "destination")

    def test_trace_target_reaches_destination_and_trims(self) -> None:
        backend = FakeBackend(
            {
                1: [models.ProbeSample(seq=1, ip="192.168.1.1", rtt_ms=1.0, status="reply")],
                2: [],  # silent intermediate hop
                3: [models.ProbeSample(seq=1, ip="8.8.8.8", rtt_ms=18.0, status="destination")],
            }
        )
        with mock.patch("ip_identifier.tracer.enrich_ips", return_value={
            "8.8.8.8": models.IPResult(
                target="8.8.8.8",
                query="8.8.8.8",
                country="United States",
                country_code="US",
                city="Ashburn",
                asn="AS15169 Google LLC",
                as_name="GOOGLE",
                isp="Google LLC",
                latitude=39.03,
                longitude=-77.5,
            )
        }), mock.patch("ip_identifier.tracer.resolve_reverse_dns_batch", return_value={"8.8.8.8": "dns.google"}):
            result = tracer.trace_target(
                "8.8.8.8",
                max_hops=10,
                probes_per_hop=2,
                workers=4,
                backend=backend,
            )

        self.assertTrue(result.ok)
        self.assertTrue(result.reached)
        self.assertEqual(len(result.hops), 3)
        self.assertEqual(result.hops[1].loss_pct, 100.0)
        self.assertEqual(result.hops[2].hostname, "dns.google")
        self.assertEqual(result.countries, ["US"])
        self.assertEqual(result.asns, ["GOOGLE"])

    def test_trace_target_runs_tcp_check_when_icmp_blocked(self) -> None:
        backend = FakeBackend(
            {
                1: [models.ProbeSample(seq=1, ip="192.168.1.1", rtt_ms=1.0, status="reply")],
            }
        )
        tcp_ok = models.TcpCheckResult(host="1.1.1.1", ip="1.1.1.1", port=443, reachable=True, rtt_ms=12.4)
        with mock.patch("ip_identifier.tracer.check_tcp_reachability", return_value=tcp_ok) as tcp_mock:
            result = tracer.trace_target(
                "1.1.1.1",
                max_hops=4,
                probes_per_hop=1,
                workers=2,
                do_dns=False,
                do_geo=False,
                backend=backend,
            )
        self.assertFalse(result.reached)
        self.assertIsNotNone(result.tcp_check)
        self.assertTrue(result.tcp_check.reachable)
        tcp_mock.assert_called_once()

    def test_check_tcp_reachability_handles_errors(self) -> None:
        fake_sock = mock.MagicMock()
        fake_sock.__enter__.return_value = fake_sock
        with mock.patch("socket.create_connection", return_value=fake_sock):
            ok = tracer.check_tcp_reachability("example.com", "93.184.216.34", 443)
        self.assertTrue(ok.reachable)
        self.assertIsNotNone(ok.rtt_ms)

        with mock.patch("socket.create_connection", side_effect=OSError("refused")):
            fail = tracer.check_tcp_reachability("example.com", "93.184.216.34", 443)
        self.assertFalse(fail.reachable)
        self.assertIn("refused", fail.error or "")

    def test_watch_trace_accumulates_rounds(self) -> None:
        backend = FakeBackend(
            {
                1: [
                    models.ProbeSample(seq=1, ip="192.168.1.1", rtt_ms=1.0, status="reply"),
                    models.ProbeSample(seq=2, ip="192.168.1.1", rtt_ms=2.0, status="reply"),
                ],
                2: [
                    models.ProbeSample(seq=1, ip="8.8.8.8", rtt_ms=10.0, status="destination"),
                    models.ProbeSample(seq=2, ip="8.8.8.8", rtt_ms=14.0, status="destination"),
                ],
            }
        )
        seen_rounds: list[int] = []
        result = tracer.watch_trace(
            "8.8.8.8",
            on_round=lambda r: seen_rounds.append(r.rounds),
            count=2,
            interval=0.0,
            max_hops=5,
            workers=2,
            do_dns=False,
            do_geo=False,
            backend=backend,
        )
        self.assertEqual(seen_rounds, [1, 2])
        self.assertEqual(result.rounds, 2)
        self.assertEqual(result.hops[1].sent, 2)
        self.assertAlmostEqual(result.hops[1].avg_ms, 12.0)


class TestTraceFormattingAndCLI(unittest.TestCase):
    def _sample_trace(self) -> models.TraceResult:
        return models.TraceResult(
            target="example.com",
            resolved_ip="93.184.216.34",
            ip_version=4,
            method="win-icmpv4",
            reached=False,
            max_hops=30,
            probes_per_hop=3,
            elapsed_ms=1234.0,
            countries=["US"],
            asns=["EDGECAST"],
            bottleneck_ttl=2,
            tcp_check=models.TcpCheckResult(host="example.com", ip="93.184.216.34", port=443, reachable=True, rtt_ms=25.5),
            hops=[
                models.HopResult(
                    ttl=1,
                    ips=["192.168.1.1"],
                    primary_ip="192.168.1.1",
                    ip_scope="private",
                    sent=3,
                    received=3,
                    loss_pct=0.0,
                    min_ms=1.0,
                    avg_ms=1.2,
                    max_ms=1.5,
                    jitter_ms=0.2,
                ),
                models.HopResult(
                    ttl=2,
                    ips=["198.51.100.1", "198.51.100.2"],
                    primary_ip="198.51.100.1",
                    hostname="edge.example.net",
                    ip_scope="public",
                    sent=3,
                    received=2,
                    loss_pct=33.3,
                    min_ms=40.0,
                    avg_ms=50.0,
                    max_ms=60.0,
                    jitter_ms=10.0,
                    anomalies=["ecmp", "loss", "spike"],
                    geo=models.IPResult(
                        target="198.51.100.1",
                        query="198.51.100.1",
                        country="United States",
                        country_code="US",
                        city="Newark",
                        asn="AS15133 Edgecast",
                        as_name="EDGECAST",
                        latitude=40.73,
                        longitude=-74.17,
                    ),
                ),
            ],
        )

    def test_format_trace_table_json_csv(self) -> None:
        tr = self._sample_trace()
        table = formatter.format_trace_table(
            tr,
            palette=formatter.Palette(enabled=False),
            show_banner=True,
            show_map=True,
            use_unicode=False,
        )
        self.assertIn("ICMP blocked", table)
        self.assertIn("TCP/443 reachable", table)
        self.assertIn("+-> 198.51.100.2 (alt path)", table)
        self.assertIn("[SPIKE]", table)
        self.assertIn("openstreetmap.org", table)
        self.assertNotIn("Next-gen parallel traceroute", table)
        self.assertNotIn("Trace to ", table)

        payload = json.loads(formatter.format_trace_json(tr))
        self.assertEqual(payload["resolved_ip"], "93.184.216.34")
        self.assertEqual(len(payload["hops"]), 2)

        csv_text = formatter.format_trace_csv(tr)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["country_code"], "US")
        self.assertIn("spike", rows[1]["anomalies"])

    def test_cli_routes_trace_subcommand_and_preserves_lookup(self) -> None:
        sample_trace = self._sample_trace()
        sample_lookup = models.IPResult(target="8.8.8.8", query="8.8.8.8", country="United States")

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.trace_target", return_value=sample_trace) as trace_mock, mock.patch("sys.stdout", stdout):
            code = cli.main(["trace", "--json", "example.com"])
        self.assertEqual(code, 0)
        trace_mock.assert_called_once()
        self.assertEqual(json.loads(stdout.getvalue())["target"], "example.com")

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.lookup_target", return_value=sample_lookup) as lookup_mock, mock.patch("sys.stdout", stdout):
            code = cli.main(["--json", "8.8.8.8"])
        self.assertEqual(code, 0)
        lookup_mock.assert_called_once()

    def test_trace_main_output_file(self) -> None:
        sample_trace = self._sample_trace()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "trace.csv"
            with mock.patch("ip_identifier.cli.trace_target", return_value=sample_trace):
                code = cli.trace_main(["--csv", "-o", str(out_path), "example.com"])
            self.assertEqual(code, 0)
            self.assertIn("198.51.100.1", out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
