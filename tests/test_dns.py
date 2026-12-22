"""Offline unit tests for the pure-Python DNS wire-protocol client & DoH."""

from __future__ import annotations

import csv
import io
import json
import socket
import struct
import unittest
from unittest import mock

from ip_identifier import cli, dns_client, formatter, models


def _build_fake_response(
    query_packet: bytes,
    answers: list[tuple[int, int, bytes]],
    flags: int = 0x8180,
) -> bytes:
    """Construct a valid DNS response echoing the query question section."""
    txid = struct.unpack_from("!H", query_packet, 0)[0]
    question = query_packet[12:]
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    body = bytearray()
    for rtype_code, ttl, rdata in answers:
        # Compression pointer back to offset 12 (the QNAME).
        body.extend(b"\xc0\x0c")
        body.extend(struct.pack("!HHIH", rtype_code, 1, ttl, len(rdata)))
        body.extend(rdata)
    return header + question + bytes(body)


def _encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


class TestDnsWireCodec(unittest.TestCase):
    def test_build_query_and_parse_a_aaaa_mx_txt_cname_caa_srv_soa(self) -> None:
        txid, pkt = dns_client.build_dns_query("example.com", "A", txid=0x1234)
        self.assertEqual(txid, 0x1234)

        soa_rdata = _encode_name("ns1.example.com") + _encode_name("admin.example.com") + struct.pack("!IIIII", 1, 2, 3, 4, 5)
        txt_rdata = b"\x05hello\x06 world"
        mx_rdata = struct.pack("!H", 10) + _encode_name("mail.example.com")
        srv_rdata = struct.pack("!HHH", 5, 10, 443) + _encode_name("svc.example.com")
        caa_rdata = bytes([0, 5]) + b"issue" + b"letsencrypt.org"

        resp = _build_fake_response(
            pkt,
            [
                (1, 300, socket.inet_pton(socket.AF_INET, "93.184.216.34")),
                (28, 300, socket.inet_pton(socket.AF_INET6, "2606:2800:220:1:248:1893:25c8:1946")),
                (5, 600, _encode_name("alias.example.com")),
                (15, 300, mx_rdata),
                (16, 120, txt_rdata),
                (6, 3600, soa_rdata),
                (33, 60, srv_rdata),
                (257, 300, caa_rdata),
            ],
        )
        rcode, aa, tc, recs = dns_client.parse_dns_response(resp, expected_txid=0x1234)
        self.assertEqual(rcode, "NOERROR")
        self.assertFalse(aa)
        self.assertFalse(tc)
        by_type = {r.rtype: r for r in recs}
        self.assertEqual(by_type["A"].value, "93.184.216.34")
        self.assertEqual(by_type["AAAA"].value, "2606:2800:220:1:248:1893:25c8:1946")
        self.assertEqual(by_type["CNAME"].value, "alias.example.com")
        self.assertEqual(by_type["MX"].priority, 10)
        self.assertEqual(by_type["MX"].value, "mail.example.com")
        self.assertEqual(by_type["TXT"].value, "hello world")
        self.assertIn("ns1.example.com admin.example.com", by_type["SOA"].value)
        self.assertEqual(by_type["SRV"].priority, 5)
        self.assertEqual(by_type["SRV"].value, "10 443 svc.example.com")
        self.assertEqual(by_type["CAA"].value, '0 issue "letsencrypt.org"')

    def test_compression_loop_raises(self) -> None:
        # Header (12 bytes) + self-pointing compression pointer at offset 12 -> 0xC00C
        malformed = struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        with self.assertRaises(dns_client.DnsProtocolError):
            dns_client.parse_dns_response(malformed, expected_txid=1)

    def test_normalize_dns_target_auto_ptr(self) -> None:
        qname, qtype = dns_client.normalize_dns_target("8.8.8.8")
        self.assertEqual(qname, "8.8.8.8.in-addr.arpa")
        self.assertEqual(qtype, "PTR")

        qname, qtype = dns_client.normalize_dns_target("https://example.com/path", "mx")
        self.assertEqual(qname, "example.com")
        self.assertEqual(qtype, "MX")


class TestDnsQueriesAndCompare(unittest.TestCase):
    def test_query_dns_tcp_fallback_on_truncation(self) -> None:
        tcp_called = False

        def fake_udp(server: str, packet: bytes, timeout: float) -> bytes:
            # Set TC flag (0x0200)
            return _build_fake_response(packet, [], flags=0x8380)

        def fake_tcp(server: str, packet: bytes, timeout: float) -> bytes:
            nonlocal tcp_called
            tcp_called = True
            return _build_fake_response(packet, [(1, 60, socket.inet_pton(socket.AF_INET, "1.1.1.1"))])

        res = dns_client.query_dns("example.com", "A", server="1.1.1.1", udp_fn=fake_udp, tcp_fn=fake_tcp)
        self.assertTrue(tcp_called)
        self.assertEqual(res.transport, "tcp")
        self.assertEqual(res.records[0].value, "1.1.1.1")

    def test_query_doh_json(self) -> None:
        payload = json.dumps({
            "Status": 0,
            "AA": False,
            "TC": False,
            "Answer": [{"name": "example.com.", "type": 1, "TTL": 300, "data": "93.184.216.34"}],
        }).encode("utf-8")

        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = payload
        fake_resp.__enter__.return_value = fake_resp

        res = dns_client.query_doh("example.com", "A", opener=lambda req, timeout: fake_resp)
        self.assertTrue(res.ok)
        self.assertEqual(res.transport, "doh")
        self.assertEqual(res.records[0].value, "93.184.216.34")

    def test_is_dns_consistent(self) -> None:
        r1 = models.DnsQueryResult(query="a.com", rtype="A", server="1.1.1.1", records=[models.DnsRecord("a.com", "A", 60, "1.2.3.4")])
        r2 = models.DnsQueryResult(query="a.com", rtype="A", server="8.8.8.8", records=[models.DnsRecord("a.com", "A", 50, "1.2.3.4")])
        r3 = models.DnsQueryResult(query="a.com", rtype="A", server="9.9.9.9", records=[models.DnsRecord("a.com", "A", 50, "5.6.7.8")])
        self.assertTrue(dns_client.is_dns_consistent([r1, r2]))
        self.assertFalse(dns_client.is_dns_consistent([r1, r3]))


class TestDnsFormatAndCLI(unittest.TestCase):
    def test_format_dns_and_compare_json_csv(self) -> None:
        res = models.DnsQueryResult(
            query="example.com",
            rtype="A",
            server="1.1.1.1",
            resolver_label="Cloudflare",
            elapsed_ms=12.4,
            records=[models.DnsRecord("example.com", "A", 300, "93.184.216.34")],
        )
        table = formatter.format_dns_table(res, formatter.Palette(enabled=False))
        self.assertIn("93.184.216.34", table)

        cmp_table = formatter.format_dns_compare_table([res], True, formatter.Palette(enabled=False))
        self.assertIn("CONSISTENT", cmp_table)

        rows = list(csv.DictReader(io.StringIO(formatter.format_dns_csv([res]))))
        self.assertEqual(rows[0]["value"], "93.184.216.34")

    def test_cli_at_server_and_compare(self) -> None:
        res = models.DnsQueryResult(query="example.com", rtype="MX", server="1.1.1.1", records=[models.DnsRecord("example.com", "MX", 300, "mail.example.com", priority=10)])
        stdout = io.StringIO()
        with mock.patch("ip_identifier.cli.query_dns", return_value=res) as mocked, mock.patch("sys.stdout", stdout):
            code = cli.main(["dns", "example.com", "MX", "@1.1.1.1", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(mocked.call_args.kwargs["server"], "1.1.1.1")
        self.assertEqual(json.loads(stdout.getvalue())["rtype"], "MX")


if __name__ == "__main__":
    unittest.main()
