"""Offline unit tests for the TLS & X.509 certificate inspector."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import json
import ssl
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ip_identifier import cli, formatter, models, tls_inspector


class TestTlsHelpers(unittest.TestCase):
    def test_parse_tls_target(self) -> None:
        self.assertEqual(tls_inspector.parse_tls_target("example.com"), ("example.com", 443))
        self.assertEqual(tls_inspector.parse_tls_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(tls_inspector.parse_tls_target("https://example.com:9443/app"), ("example.com", 9443))
        self.assertEqual(tls_inspector.parse_tls_target("[::1]:8443"), ("::1", 8443))

    def test_match_hostname_pattern(self) -> None:
        self.assertTrue(tls_inspector.match_hostname_pattern("example.com", "EXAMPLE.COM"))
        self.assertTrue(tls_inspector.match_hostname_pattern("*.example.com", "api.example.com"))
        self.assertFalse(tls_inspector.match_hostname_pattern("*.example.com", "a.b.example.com"))
        self.assertFalse(tls_inspector.match_hostname_pattern("*.example.com", "example.com"))

    def test_parse_cert_dict_statuses(self) -> None:
        now = datetime(2026, 12, 22, tzinfo=timezone.utc)
        fmt = "%b %d %H:%M:%S %Y GMT"
        base_cert = {
            "subject": ((("commonName", "example.com"),), (("organizationName", "Example Inc"),)),
            "issuer": ((("commonName", "Test CA"),),),
            "notBefore": (now - timedelta(days=30)).strftime(fmt),
            "serialNumber": "ABCDEF1234",
            "version": 3,
            "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
        }

        valid = tls_inspector._parse_cert_dict({**base_cert, "notAfter": (now + timedelta(days=90)).strftime(fmt)}, b"abc", "api.example.com", 30, now=now)
        self.assertEqual(valid.status, "valid")
        self.assertTrue(valid.hostname_matched)
        self.assertFalse(valid.self_signed)
        self.assertIsNotNone(valid.sha256_fingerprint)

        expiring = tls_inspector._parse_cert_dict({**base_cert, "notAfter": (now + timedelta(days=10)).strftime(fmt)}, b"abc", "example.com", 30, now=now)
        self.assertEqual(expiring.status, "expiring")

        expired = tls_inspector._parse_cert_dict({**base_cert, "notAfter": (now - timedelta(days=2)).strftime(fmt)}, b"abc", "example.com", 30, now=now)
        self.assertEqual(expired.status, "expired")

        self_signed = tls_inspector._parse_cert_dict(
            {**base_cert, "issuer": base_cert["subject"], "notAfter": (now + timedelta(days=90)).strftime(fmt)},
            b"abc",
            "example.com",
            30,
            now=now,
        )
        self.assertTrue(self_signed.self_signed)


class TestTlsInspectAndCLI(unittest.TestCase):
    def test_inspect_tls_verified_and_failed(self) -> None:
        now = datetime.now(timezone.utc)
        fmt = "%b %d %H:%M:%S %Y GMT"
        fake_cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "DigiCert"),),),
            "notBefore": (now - timedelta(days=10)).strftime(fmt),
            "notAfter": (now + timedelta(days=100)).strftime(fmt),
            "subjectAltName": (("DNS", "example.com"),),
            "serialNumber": "0123",
            "version": 3,
        }

        fake_raw = mock.MagicMock()
        fake_raw.__enter__.return_value = fake_raw
        fake_tls = mock.MagicMock()
        fake_tls.__enter__.return_value = fake_tls
        fake_tls.version.return_value = "TLSv1.3"
        fake_tls.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_tls.selected_alpn_protocol.return_value = "h2"
        fake_tls.getpeercert.side_effect = lambda binary_form=False: b"der-bytes" if binary_form else fake_cert

        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls

        with (
            mock.patch("ip_identifier.tls_inspector.resolve_target", return_value=("93.184.216.34", "example.com", mock.Mock(version=4))),
            mock.patch("socket.create_connection", return_value=fake_raw),
            mock.patch("ip_identifier.tls_inspector._create_verified_context", return_value=fake_ctx),
            mock.patch("ssl.DER_cert_to_PEM_cert", return_value="-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"),
        ):
            res = tls_inspector.inspect_tls("example.com", include_pem=True, do_geo=False)

        self.assertTrue(res.verified)
        self.assertEqual(res.tls_version, "TLSv1.3")
        self.assertEqual(res.alpn, "h2")
        self.assertIn("BEGIN CERTIFICATE", res.pem or "")

    def test_tls_result_is_ok_strict_and_cli(self) -> None:
        expiring = models.TlsResult(
            target="example.com",
            host="example.com",
            port=443,
            resolved_ip="93.184.216.34",
            verified=True,
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            supported_protocols={"TLSv1.0": True, "TLSv1.3": True},
            cert=models.TlsCertInfo(subject_cn="example.com", issuer_cn="CA", days_remaining=10, status="expiring", not_after="2027-01-01T00:00:00Z"),
        )
        self.assertTrue(expiring.is_ok(strict=False))
        self.assertFalse(expiring.is_ok(strict=True))

        table = formatter.format_tls_table([expiring], formatter.Palette(enabled=False))
        self.assertIn("EXPIRING in 10d", table)
        self.assertIn("TLSv1.0:YES(deprecated)", table)

        rows = list(csv.DictReader(io.StringIO(formatter.format_tls_csv([expiring]))))
        self.assertEqual(rows[0]["cert_status"], "expiring")

        with tempfile.TemporaryDirectory() as tmpdir:
            pem_path = Path(tmpdir) / "cert.pem"
            expiring.pem = "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n"
            stdout = io.StringIO()
            with mock.patch("ip_identifier.cli.inspect_tls_targets", return_value=[expiring]), mock.patch("sys.stdout", stdout):
                code = cli.tls_main(["--strict", "--save-pem", str(pem_path), "--json", "example.com"])
            self.assertEqual(code, 1)
            self.assertIn("BEGIN CERTIFICATE", pem_path.read_text(encoding="utf-8"))
            self.assertEqual(json.loads(stdout.getvalue())["tls_version"], "TLSv1.3")


if __name__ == "__main__":
    unittest.main()
