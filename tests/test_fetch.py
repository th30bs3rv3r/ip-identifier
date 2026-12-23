"""Offline integration & unit tests for ip-fetch using a local ThreadingHTTPServer."""

from __future__ import annotations

import gzip
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import unittest
from unittest import mock
import zlib

from nwtools.fetch import cli, engine, formatter, helpers

LARGE_BLOB = bytes((i * 37) % 256 for i in range(400_000))
LARGE_BLOB_SHA256 = hashlib.sha256(LARGE_BLOB).hexdigest()


class _Handler(BaseHTTPRequestHandler):
    retry_counts: dict[str, int] = {}

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _send_json(self, code: int, payload: dict, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_HEAD(self) -> None:  # noqa: N802
        if self.path == "/secure":
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/echo"):
            self._send_json(
                200,
                {
                    "path": self.path,
                    "method": "GET",
                    "auth": self.headers.get("Authorization"),
                    "cookie": self.headers.get("Cookie"),
                    "items": [{"name": "alpha"}, {"name": "beta"}],
                },
            )
            return

        if self.path == "/gzip":
            compressed = gzip.compress(json.dumps({"ok": True, "enc": "gzip"}).encode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(compressed)
            return

        if self.path == "/deflate":
            compressed = zlib.compress(json.dumps({"ok": True, "enc": "deflate"}).encode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Encoding", "deflate")
            self.send_header("Content-Length", str(len(compressed)))
            self.end_headers()
            self.wfile.write(compressed)
            return

        if self.path == "/redir1":
            self.send_response(301)
            self.send_header("Location", "/redir2")
            self.end_headers()
            return

        if self.path == "/redir2":
            self.send_response(302)
            self.send_header("Location", "/echo")
            self.end_headers()
            return

        if self.path == "/loop-a":
            self.send_response(302)
            self.send_header("Location", "/loop-b")
            self.end_headers()
            return

        if self.path == "/loop-b":
            self.send_response(302)
            self.send_header("Location", "/loop-a")
            self.end_headers()
            return

        if self.path == "/flaky":
            count = self.retry_counts.get("flaky", 0) + 1
            self.retry_counts["flaky"] = count
            if count < 3:
                self._send_json(429, {"error": "rate limited"}, extra_headers={"Retry-After": "0"})
                return
            self._send_json(200, {"recovered": True, "attempt": count})
            return

        if self.path == "/blob":
            range_hdr = self.headers.get("Range")
            if range_hdr:
                match = re.match(r"bytes=(\d+)-(\d*)", range_hdr)
                if match:
                    start = int(match.group(1))
                    end = int(match.group(2)) if match.group(2) else len(LARGE_BLOB) - 1
                    if start >= len(LARGE_BLOB):
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{len(LARGE_BLOB)}")
                        self.end_headers()
                        return
                    chunk = LARGE_BLOB[start : end + 1]
                    self.send_response(206)
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{len(LARGE_BLOB)}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    self.wfile.write(chunk)
                    return

            self.send_response(200)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="..\\..\\evil.bin"')
            self.send_header("Content-Length", str(len(LARGE_BLOB)))
            self.end_headers()
            self.wfile.write(LARGE_BLOB)
            return

        if self.path == "/404":
            self._send_json(404, {"error": "not found"})
            return

        self._send_json(200, {"ok": True})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length)
        ctype = self.headers.get("Content-Type") or ""
        parsed_json = None
        if "application/json" in ctype:
            parsed_json = json.loads(raw.decode("utf-8"))
        self._send_json(
            200,
            {
                "method": "POST",
                "content_type": ctype,
                "json": parsed_json,
                "body_len": len(raw),
                "has_multipart": "multipart/form-data" in ctype and b"upload-content" in raw,
            },
        )


class TestHelpers(unittest.TestCase):
    def test_build_request_url_defaults_and_query(self) -> None:
        self.assertEqual(helpers.build_request_url("example.com"), "https://example.com/")
        self.assertEqual(helpers.build_request_url("localhost:8000/api"), "http://localhost:8000/api")
        self.assertEqual(helpers.build_request_url("127.0.0.1:8080/x", ["a=1", "b=two"]), "http://127.0.0.1:8080/x?a=1&b=two")

    def test_header_crlf_rejected(self) -> None:
        with self.assertRaises(helpers.RequestBuildError):
            helpers.parse_headers(["X-Bad: val\r\nInjected: 1"])

    def test_sanitize_and_content_disposition(self) -> None:
        self.assertEqual(helpers.derive_download_filename("https://x/a.bin", 'attachment; filename="..\\..\\evil.bin"'), "evil.bin")
        self.assertEqual(helpers.derive_download_filename("https://x/a.bin", "attachment; filename*=UTF-8''report%201.pdf"), "report 1.pdf")
        self.assertEqual(helpers.derive_download_filename("https://x/dir/data.json"), "data.json")

    def test_pick_json_path(self) -> None:
        data = {"data": {"items": [{"name": "a"}, {"name": "b"}]}, "headers": {"User-Agent": "ip-fetch"}}
        self.assertEqual(helpers.pick_json_path(data, "data.items[1].name"), "b")
        self.assertEqual(helpers.pick_json_path(data, 'headers["User-Agent"]'), "ip-fetch")
        with self.assertRaises(KeyError):
            helpers.pick_json_path(data, "data.missing")

    def test_security_audit_grades(self) -> None:
        full_headers = [
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ]
        good = helpers.audit_security_headers(full_headers, is_https=True)
        self.assertEqual(good.grade, "A")
        self.assertEqual(good.score, 100)

        bad = helpers.audit_security_headers([], is_https=True)
        self.assertEqual(bad.grade, "F")
        self.assertEqual(bad.score, 0)


class TestFetchEngineAndCLI(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_get_query_auth_and_pick(self) -> None:
        res = engine.fetch_url(
            f"{self.base_url}/echo",
            query_params=["foo=bar"],
            bearer="secret-tok",
            pick_expr="items[1].name",
        )
        self.assertTrue(res.is_ok())
        self.assertEqual(res.picked_value, "beta")
        payload = json.loads(res.body_bytes)
        self.assertEqual(payload["auth"], "Bearer secret-tok")
        self.assertIn("foo=bar", payload["path"])
        self.assertIsNotNone(res.timing.ttfb_ms)

    def test_post_json_and_multipart(self) -> None:
        res = engine.fetch_url(
            f"{self.base_url}/upload",
            json_items=["name=prince", "active=true", "score=42"],
        )
        self.assertTrue(res.is_ok())
        data = json.loads(res.body_bytes)
        self.assertEqual(data["json"], {"name": "prince", "active": True, "score": 42})

        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "up.txt"
            f.write_bytes(b"upload-content")
            mp = engine.fetch_url(f"{self.base_url}/upload", form_items=["field=v", f"file=@{f}"])
        self.assertTrue(mp.is_ok())
        self.assertTrue(json.loads(mp.body_bytes)["has_multipart"])

    def test_gzip_and_deflate_decompression(self) -> None:
        gz = engine.fetch_url(f"{self.base_url}/gzip")
        self.assertEqual(json.loads(gz.body_bytes), {"ok": True, "enc": "gzip"})

        df = engine.fetch_url(f"{self.base_url}/deflate")
        self.assertEqual(json.loads(df.body_bytes), {"ok": True, "enc": "deflate"})

    def test_redirect_chain_and_loop_detection(self) -> None:
        ok = engine.fetch_url(f"{self.base_url}/redir1")
        self.assertTrue(ok.is_ok())
        self.assertEqual(len(ok.redirects), 2)
        self.assertTrue((ok.final_url or "").endswith("/echo"))

        loop = engine.fetch_url(f"{self.base_url}/loop-a")
        self.assertFalse(loop.is_ok())
        self.assertIn("loop", (loop.error or "").lower())

    def test_retry_after_recovers_from_429(self) -> None:
        _Handler.retry_counts.clear()
        res = engine.fetch_url(f"{self.base_url}/flaky", retries=3, retry_delay=0.01)
        self.assertTrue(res.is_ok())
        self.assertEqual(res.attempts, 3)
        self.assertTrue(json.loads(res.body_bytes)["recovered"])

    def test_parallel_download_resume_and_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dest = Path(tmpdir) / "blob.bin"
            res = engine.fetch_url(
                f"{self.base_url}/blob",
                output_path=str(dest),
                parts=4,
                expected_sha256=LARGE_BLOB_SHA256,
            )
            self.assertTrue(res.is_ok())
            self.assertEqual(res.parts_used, 4)
            self.assertTrue(res.checksum_ok)
            self.assertEqual(dest.read_bytes(), LARGE_BLOB)

            # Test checksum mismatch fails.
            bad = engine.fetch_url(f"{self.base_url}/blob", output_path=str(dest), parts=1, expected_sha256="0" * 64)
            self.assertFalse(bad.is_ok())
            self.assertFalse(bad.checksum_ok)

            # Test resume from partial file.
            partial = Path(tmpdir) / "partial.bin"
            partial.write_bytes(LARGE_BLOB[:100_000])
            resumed = engine.fetch_url(f"{self.base_url}/blob", output_path=str(partial), resume=True)
            self.assertTrue(resumed.is_ok())
            self.assertEqual(resumed.resumed_from, 100_000)
            self.assertEqual(partial.read_bytes(), LARGE_BLOB)

    def test_cross_origin_redirect_strips_auth_and_cookie(self) -> None:
        # Directly test helper used on cross-origin hops.
        hdrs = [("Authorization", "Bearer tok"), ("Cookie", "a=1"), ("X-Keep", "yes")]
        stripped = engine._strip_sensitive_headers(hdrs)
        self.assertEqual(stripped, [("X-Keep", "yes")])

    def test_cli_meta_json_audit_fail_and_remote_name(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            rc = cli.main([f"{self.base_url}/secure", "-I", "--audit", "--meta-json"])
        self.assertEqual(rc, 0)
        meta = json.loads(stdout.getvalue())
        self.assertEqual(meta["status_code"], 200)
        self.assertEqual(meta["audit"]["score"], 80)  # HTTP so HSTS is n/a

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            rc = cli.main([f"{self.base_url}/404", "--fail", "--silent"])
        self.assertEqual(rc, 1)

        with tempfile.TemporaryDirectory() as tmpdir:
            old_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                stderr = io.StringIO()
                with mock.patch("sys.stderr", stderr):
                    rc = cli.main([f"{self.base_url}/blob", "-O", "--parts", "4", "--silent"])
                self.assertEqual(rc, 0)
                saved = Path(tmpdir) / "evil.bin"
                self.assertTrue(saved.is_file())
                self.assertEqual(saved.read_bytes(), LARGE_BLOB)
            finally:
                os.chdir(old_cwd)


if __name__ == "__main__":
    unittest.main()
