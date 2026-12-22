"""Unit tests for ip-identifier (offline, no live network calls)."""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ip_identifier import cli, formatter, models, providers

SAMPLE_IP_API = {
    "status": "success",
    "continent": "North America",
    "continentCode": "NA",
    "country": "United States",
    "countryCode": "US",
    "region": "VA",
    "regionName": "Virginia",
    "city": "Ashburn",
    "district": "",
    "zip": "20149",
    "lat": 39.03,
    "lon": -77.5,
    "timezone": "America/New_York",
    "offset": -18000,
    "currency": "USD",
    "isp": "Google LLC",
    "org": "Google Public DNS",
    "as": "AS15169 Google LLC",
    "asname": "GOOGLE",
    "reverse": "dns.google",
    "mobile": False,
    "proxy": False,
    "hosting": True,
    "query": "8.8.8.8",
}

SAMPLE_IPWHO = {
    "ip": "1.1.1.1",
    "success": True,
    "type": "IPv4",
    "continent": "Oceania",
    "continent_code": "OC",
    "country": "Australia",
    "country_code": "AU",
    "region": "Queensland",
    "region_code": "QLD",
    "city": "South Brisbane",
    "postal": "4101",
    "latitude": -27.4766,
    "longitude": 153.0166,
    "connection": {
        "asn": 13335,
        "org": "Cloudflare, Inc.",
        "isp": "Cloudflare, Inc.",
        "domain": "cloudflare.com",
    },
    "timezone": {
        "id": "Australia/Brisbane",
        "utc": "+10:00",
    },
    "currency": {
        "code": "AUD",
    },
}


class TestModels(unittest.TestCase):
    def test_classify_ip_scopes(self) -> None:
        self.assertEqual(models.classify_ip(ipaddress.ip_address("127.0.0.1")), "loopback")
        self.assertEqual(models.classify_ip(ipaddress.ip_address("::1")), "loopback")
        self.assertEqual(models.classify_ip(ipaddress.ip_address("192.168.1.1")), "private")
        self.assertEqual(models.classify_ip(ipaddress.ip_address("169.254.1.1")), "link-local")
        self.assertEqual(models.classify_ip(ipaddress.ip_address("100.64.0.1")), "cgnat")
        self.assertEqual(models.classify_ip(ipaddress.ip_address("224.0.0.1")), "multicast")
        self.assertEqual(models.classify_ip(ipaddress.ip_address("8.8.8.8")), "public")
        self.assertFalse(models.is_public_ip("100.64.0.1"))
        self.assertTrue(models.is_public_ip("8.8.8.8"))

    def test_format_utc_offset(self) -> None:
        self.assertEqual(models.format_utc_offset(19800), "UTC+05:30")
        self.assertEqual(models.format_utc_offset(-18000), "UTC-05:00")
        self.assertEqual(models.format_utc_offset(0), "UTC+00:00")
        self.assertIsNone(models.format_utc_offset(None))
        self.assertIsNone(models.format_utc_offset(True))

    def test_map_url(self) -> None:
        res = models.IPResult(target="8.8.8.8", latitude=39.03, longitude=-77.5)
        self.assertIn("mlat=39.03", res.map_url or "")
        self.assertIn("mlon=-77.5", res.map_url or "")
        empty = models.IPResult(target="127.0.0.1")
        self.assertIsNone(empty.map_url)


class TestProviders(unittest.TestCase):
    def test_resolve_target_self_and_literals(self) -> None:
        self.assertEqual(providers.resolve_target(""), ("", None, None))
        self.assertEqual(providers.resolve_target("me"), ("", None, None))
        self.assertEqual(providers.resolve_target("SELF"), ("", None, None))

        query_ip, hostname, ip_obj = providers.resolve_target("8.8.8.8")
        self.assertEqual(query_ip, "8.8.8.8")
        self.assertIsNone(hostname)
        self.assertEqual(ip_obj.version, 4)

        query_ip, hostname, ip_obj = providers.resolve_target("[2001:4860:4860::8888]")
        self.assertEqual(query_ip, "2001:4860:4860::8888")
        self.assertIsNone(hostname)
        self.assertEqual(ip_obj.version, 6)

    def test_resolve_target_hostname(self) -> None:
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]
        with mock.patch("socket.getaddrinfo", return_value=fake_infos):
            query_ip, hostname, ip_obj = providers.resolve_target("example.com")
        self.assertEqual(query_ip, "93.184.216.34")
        self.assertEqual(hostname, "example.com")
        self.assertEqual(ip_obj.version, 4)

    def test_resolve_target_url_and_family(self) -> None:
        fake_infos = [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
        ]
        with mock.patch("socket.getaddrinfo", return_value=fake_infos) as mocked:
            query_ip, hostname, ip_obj = providers.resolve_target("https://example.com:8443/path", family=socket.AF_INET6)
        self.assertEqual(hostname, "example.com")
        self.assertEqual(ip_obj.version, 6)
        self.assertEqual(query_ip, "2606:2800:220:1:248:1893:25c8:1946")
        self.assertEqual(mocked.call_args.kwargs["family"], socket.AF_INET6)

        with self.assertRaises(providers.ProviderError):
            providers.resolve_target("8.8.8.8", family=socket.AF_INET6)

    def test_lookup_batch_and_enrich_fallback(self) -> None:
        calls: list[int] = []

        def fake_batch(url: str, body: list[dict[str, str]], timeout: float) -> list[dict]:
            calls.append(len(body))
            return [{**SAMPLE_IP_API, "query": item["query"]} for item in body]

        # Generate 105 public IPs to verify chunking at 100.
        ips = [f"8.8.{i // 256}.{i % 256}" for i in range(1, 106)]
        ips.extend(["192.168.1.1", "100.64.0.1"])  # ignored offline
        batch_res = providers.lookup_batch_ip_api(ips, batch_fetcher=fake_batch)
        self.assertEqual(calls, [100, 5])
        self.assertEqual(len(batch_res), 105)

        def fail_batch(url: str, body: list[dict[str, str]], timeout: float) -> list[dict]:
            raise providers.ProviderError("batch unavailable")

        enriched = providers.enrich_ips(
            ["1.1.1.1", "192.168.1.1"],
            provider="auto",
            batch_fetcher=fail_batch,
            fetcher=lambda u, t: SAMPLE_IPWHO,
        )
        self.assertIn("1.1.1.1", enriched)
        self.assertEqual(enriched["1.1.1.1"].provider, "ipwho")
        self.assertNotIn("192.168.1.1", enriched)

    def test_resolve_target_failure(self) -> None:
        with mock.patch("socket.getaddrinfo", side_effect=socket.gaierror("not found")):
            with self.assertRaises(providers.ProviderError):
                providers.resolve_target("nonexistent.invalid")

    def test_lookup_ip_api_mapping_and_lat_lon_labels(self) -> None:
        seen_urls: list[str] = []

        def fake_fetcher(url: str, timeout: float) -> dict:
            seen_urls.append(url)
            return SAMPLE_IP_API

        result = providers.lookup_target("8.8.8.8", provider="ip-api", fetcher=fake_fetcher)
        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "ip-api")
        self.assertEqual(result.latitude, 39.03)
        self.assertEqual(result.longitude, -77.5)
        self.assertEqual(result.utc_offset, "UTC-05:00")
        self.assertTrue(result.hosting)
        self.assertIn("http://ip-api.com/json/8.8.8.8?fields=", seen_urls[0])

    def test_lookup_ipwho_uses_https(self) -> None:
        seen_urls: list[str] = []

        def fake_fetcher(url: str, timeout: float) -> dict:
            seen_urls.append(url)
            return SAMPLE_IPWHO

        result = providers.lookup_target("1.1.1.1", provider="ipwho", fetcher=fake_fetcher)
        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "ipwho")
        self.assertEqual(result.asn, "AS13335")
        self.assertEqual(result.utc_offset, "UTC+10:00")
        self.assertEqual(result.currency, "AUD")
        self.assertEqual(seen_urls[0], "https://ipwho.is/1.1.1.1")

    def test_lookup_auto_falls_back_to_ipwho(self) -> None:
        calls: list[str] = []

        def flaky_fetcher(url: str, timeout: float) -> dict:
            calls.append(url)
            if "ip-api.com" in url:
                raise providers.ProviderError("HTTP 429: Too Many Requests")
            return SAMPLE_IPWHO

        result = providers.lookup_target("1.1.1.1", provider="auto", fetcher=flaky_fetcher)
        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "ipwho")
        self.assertEqual(len(calls), 2)

    def test_lookup_private_ip_skips_network(self) -> None:
        def should_not_be_called(url: str, timeout: float) -> dict:
            raise AssertionError("Network should not be called for private IPs")

        result = providers.lookup_target("192.168.0.1", fetcher=should_not_be_called)
        self.assertTrue(result.ok)
        self.assertEqual(result.provider, "local")
        self.assertEqual(result.ip_scope, "private")


class TestFormatter(unittest.TestCase):
    def _sample_result(self) -> models.IPResult:
        return providers.lookup_ip_api("8.8.8.8", "8.8.8.8", None, 5.0, lambda u, t: SAMPLE_IP_API)

    def test_table_output_lat_lon_not_swapped(self) -> None:
        text = formatter.format_tables(
            [self._sample_result()],
            palette=formatter.Palette(enabled=False),
            show_banner=True,
            show_map=True,
        )
        self.assertIn("Latitude    : 39.030000", text)
        self.assertIn("Longitude   : -77.500000", text)
        self.assertIn("Hosting/DC", text)
        self.assertIn("openstreetmap.org", text)
        self.assertTrue("██╗" in text or "___ ____" in text)

    def test_error_table_output(self) -> None:
        err = models.IPResult(target="bad.host", status="error", error="Could not resolve")
        text = formatter.format_result_table(err, palette=formatter.Palette(enabled=False))
        self.assertIn("Status      : Error", text)
        self.assertIn("Could not resolve", text)

    def test_json_output_single_and_multiple(self) -> None:
        one = self._sample_result()
        single_payload = json.loads(formatter.format_json([one]))
        self.assertIsInstance(single_payload, dict)
        self.assertEqual(single_payload["query"], "8.8.8.8")

        multi_payload = json.loads(formatter.format_json([one, one]))
        self.assertIsInstance(multi_payload, list)
        self.assertEqual(len(multi_payload), 2)

    def test_csv_output(self) -> None:
        text = formatter.format_csv([self._sample_result()])
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["query"], "8.8.8.8")
        self.assertEqual(rows[0]["latitude"], "39.03")
        self.assertEqual(rows[0]["longitude"], "-77.5")


class TestCLI(unittest.TestCase):
    def test_load_targets_defaults_to_me(self) -> None:
        self.assertEqual(cli.load_targets([], None), ["me"])

    def test_load_targets_from_file_and_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target_file = Path(tmpdir) / "ips.txt"
            target_file.write_text("# comment\n\n8.8.8.8\n1.1.1.1\n", encoding="utf-8")
            self.assertEqual(cli.load_targets(["example.com"], str(target_file)), ["example.com", "8.8.8.8", "1.1.1.1"])

        fake_stdin = io.StringIO("# header\n9.9.9.9\n")
        self.assertEqual(cli.load_targets([], "-", stdin=fake_stdin), ["9.9.9.9"])

    def test_load_targets_missing_file(self) -> None:
        with self.assertRaises(OSError):
            cli.load_targets([], "does-not-exist-12345.txt")

    def test_main_json_and_exit_codes(self) -> None:
        ok_res = models.IPResult(target="8.8.8.8", query="8.8.8.8", country="United States", latitude=39.03, longitude=-77.5)
        err_res = models.IPResult(target="bad", status="error", error="failed")

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.lookup_target", return_value=ok_res), mock.patch("sys.stdout", stdout):
            code = cli.main(["--json", "8.8.8.8"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(stdout.getvalue())["query"], "8.8.8.8")

        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.lookup_target", return_value=err_res), mock.patch("sys.stdout", stdout):
            code = cli.main(["--json", "bad"])
        self.assertEqual(code, 1)

    def test_main_https_shortcut_and_output_file(self) -> None:
        ok_res = models.IPResult(target="1.1.1.1", query="1.1.1.1", provider="ipwho")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "out.csv"
            with mock.patch("ip_identifier.cli.lookup_target", return_value=ok_res) as mocked:
                code = cli.main(["--https", "--csv", "-o", str(out_path), "1.1.1.1"])
            self.assertEqual(code, 0)
            self.assertEqual(mocked.call_args.kwargs["provider"], "ipwho")
            self.assertIn("1.1.1.1", out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
