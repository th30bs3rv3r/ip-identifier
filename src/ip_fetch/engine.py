"""Timed HTTP/1.1 + TLS engine, redirects, retries, resume, and parallel downloads."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import email.utils
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import random
import shutil
import socket
import ssl
import tempfile
import threading
import time
from typing import Any, Callable, Optional, Sequence
from urllib.parse import urljoin, urlparse
import zlib

from . import __version__
from .helpers import (
    CookieStore,
    RequestBuildError,
    audit_security_headers,
    build_auth_header,
    build_body,
    build_request_url,
    derive_download_filename,
    lookup_geo_info,
    parse_headers,
    pick_json_path,
)
from .models import FetchResult, FetchTiming, RedirectHop, TlsSummary

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+
except ImportError:  # pragma: no cover
    _stdlib_zstd = None

DEFAULT_TIMEOUT = 15.0
DEFAULT_MAX_REDIRECTS = 10
DEFAULT_RETRIES = 2
DEFAULT_RETRY_DELAY = 0.5
AUTO_PARALLEL_THRESHOLD = 4 * 1024 * 1024  # 4 MiB
EXPLICIT_PARALLEL_THRESHOLD = 256 * 1024   # 256 KiB
CHUNK_SIZE = 65536
RETRYABLE_STATUS_CODES = {429, 502, 503, 504}
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie"}

ProgressCallback = Callable[[int, Optional[int], float], None]


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _origin_key(url: str) -> tuple[str, str, int]:
    p = urlparse(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port or _default_port(scheme)
    return scheme, host, port


def _strip_sensitive_headers(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    return [(k, v) for k, v in headers if k.lower() not in SENSITIVE_HEADERS]


def _set_header(headers: list[tuple[str, str]], name: str, value: str) -> list[tuple[str, str]]:
    target = name.lower()
    filtered = [(k, v) for k, v in headers if k.lower() != target]
    filtered.append((name, value))
    return filtered


def _has_header(headers: Sequence[tuple[str, str]], name: str) -> bool:
    target = name.lower()
    return any(k.lower() == target for k, _ in headers)


def _create_ssl_context(insecure: bool = False) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    return ctx


def _extract_rdn(rdn: Any, field_name: str) -> Optional[str]:
    for group in rdn or ():
        for pair in group:
            if len(pair) == 2 and pair[0] == field_name:
                return str(pair[1])
    return None


def _build_tls_summary(tls_sock: ssl.SSLSocket, verified: bool) -> TlsSummary:
    cipher = tls_sock.cipher()
    cert = tls_sock.getpeercert() or {}
    expires_iso: Optional[str] = None
    days_remaining: Optional[int] = None
    raw_after = cert.get("notAfter")
    if raw_after:
        try:
            na_dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(raw_after), tz=timezone.utc)
            expires_iso = na_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            days_remaining = int((na_dt - datetime.now(timezone.utc)).total_seconds() // 86400)
        except (ValueError, OSError):
            pass
    return TlsSummary(
        version=tls_sock.version(),
        cipher=cipher[0] if cipher else None,
        cipher_bits=cipher[2] if cipher else None,
        alpn=tls_sock.selected_alpn_protocol(),
        issuer=_extract_rdn(cert.get("issuer"), "commonName"),
        subject=_extract_rdn(cert.get("subject"), "commonName"),
        expires=expires_iso,
        days_remaining=days_remaining,
        verified=verified,
    )


def _decompress_bytes(data: bytes, content_encoding: Optional[str]) -> bytes:
    if not content_encoding or not data:
        return data
    encodings = [e.strip().lower() for e in content_encoding.split(",") if e.strip()]
    out = data
    for enc in reversed(encodings):
        if enc in ("identity", ""):
            continue
        if enc == "gzip":
            out = gzip.decompress(out)
        elif enc == "deflate":
            try:
                out = zlib.decompress(out)
            except zlib.error:
                out = zlib.decompress(out, -zlib.MAX_WBITS)
        elif enc == "zstd" and _stdlib_zstd is not None:
            out = _stdlib_zstd.decompress(out)
    return out


def _parse_retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    stripped = value.strip()
    if stripped.isdigit():
        return min(60.0, float(stripped))
    try:
        dt = email.utils.parsedate_to_datetime(stripped)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = (dt - datetime.now(timezone.utc)).total_seconds()
        return min(60.0, max(0.0, delta))
    except (TypeError, ValueError):
        return None


def _open_timed_connection(
    url: str,
    timeout: float,
    family: Optional[int],
    insecure: bool,
    proxy: Optional[str],
    http10: bool,
) -> tuple[http.client.HTTPConnection, str, str, FetchTiming, Optional[TlsSummary]]:
    """Open an HTTP/HTTPS connection with per-phase timing measurements."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    port = parsed.port or _default_port(scheme)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    timing = FetchTiming()
    tls_info: Optional[TlsSummary] = None

    if proxy:
        pp = urlparse(proxy if "://" in proxy else f"http://{proxy}")
        proxy_host = pp.hostname or ""
        proxy_port = pp.port or _default_port(pp.scheme or "http")
        t_dns = time.perf_counter()
        infos = socket.getaddrinfo(proxy_host, proxy_port, family=family or socket.AF_UNSPEC, type=socket.SOCK_STREAM)
        timing.dns_ms = (time.perf_counter() - t_dns) * 1000.0
        resolved_ip = infos[0][4][0]
        t_tcp = time.perf_counter()
        raw_sock = socket.create_connection((resolved_ip, proxy_port), timeout=timeout)
        raw_sock.settimeout(timeout)
        timing.tcp_ms = (time.perf_counter() - t_tcp) * 1000.0

        if scheme == "https":
            connect_req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode("ascii")
            raw_sock.sendall(connect_req)
            resp_buf = b""
            while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 8192:
                chunk = raw_sock.recv(1024)
                if not chunk:
                    break
                resp_buf += chunk
            status_line = resp_buf.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            if " 200 " not in status_line:
                raw_sock.close()
                raise OSError(f"Proxy CONNECT failed: {status_line}")
            ctx = _create_ssl_context(insecure=insecure)
            t_tls = time.perf_counter()
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            timing.tls_ms = (time.perf_counter() - t_tls) * 1000.0
            tls_info = _build_tls_summary(tls_sock, verified=not insecure)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            conn.sock = tls_sock
            target_path = path
        else:
            conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=timeout)
            conn.sock = raw_sock
            target_path = url
    else:
        t_dns = time.perf_counter()
        infos = socket.getaddrinfo(host, port, family=family or socket.AF_UNSPEC, type=socket.SOCK_STREAM)
        timing.dns_ms = (time.perf_counter() - t_dns) * 1000.0
        resolved_ip = infos[0][4][0]
        t_tcp = time.perf_counter()
        raw_sock = socket.create_connection((resolved_ip, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        timing.tcp_ms = (time.perf_counter() - t_tcp) * 1000.0

        if scheme == "https":
            ctx = _create_ssl_context(insecure=insecure)
            t_tls = time.perf_counter()
            try:
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            except Exception:
                raw_sock.close()
                raise
            timing.tls_ms = (time.perf_counter() - t_tls) * 1000.0
            tls_info = _build_tls_summary(tls_sock, verified=not insecure)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            conn.sock = tls_sock
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.sock = raw_sock
        target_path = path

    if http10:
        conn._http_vsn = 10  # type: ignore[attr-defined]
        conn._http_vsn_str = "HTTP/1.0"  # type: ignore[attr-defined]

    return conn, target_path, resolved_ip, timing, tls_info


def _format_http_version(version_num: int) -> str:
    if version_num == 10:
        return "HTTP/1.0"
    if version_num == 11:
        return "HTTP/1.1"
    return f"HTTP/{version_num / 10:.1f}"


def _send_single_request(
    url: str,
    method: str,
    headers: list[tuple[str, str]],
    body: Optional[bytes],
    timeout: float,
    family: Optional[int],
    insecure: bool,
    proxy: Optional[str],
    http10: bool,
    allow_compression: bool = True,
) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse, str, FetchTiming, Optional[TlsSummary], float]:
    """Open connection, send HTTP request, and return response ready to read body."""
    req_started = time.perf_counter()
    conn, target_path, resolved_ip, timing, tls_info = _open_timed_connection(
        url, timeout=timeout, family=family, insecure=insecure, proxy=proxy, http10=http10
    )

    send_headers = list(headers)
    if not _has_header(send_headers, "User-Agent"):
        send_headers.append(("User-Agent", f"ip-fetch/{__version__}"))
    if not _has_header(send_headers, "Accept"):
        send_headers.append(("Accept", "*/*"))
    if allow_compression and not _has_header(send_headers, "Accept-Encoding") and not _has_header(send_headers, "Range"):
        enc = "gzip, deflate, zstd" if _stdlib_zstd is not None else "gzip, deflate"
        send_headers.append(("Accept-Encoding", enc))
    if not _has_header(send_headers, "Connection"):
        send_headers.append(("Connection", "close"))
    if body is not None and not _has_header(send_headers, "Content-Length"):
        send_headers.append(("Content-Length", str(len(body))))

    parsed = urlparse(url)
    host_header = parsed.hostname or ""
    if parsed.port and parsed.port != _default_port(parsed.scheme):
        host_header = f"{host_header}:{parsed.port}"
    if ":" in host_header and not host_header.startswith("[") and (parsed.port is None):
        host_header = f"[{host_header}]"

    t_send = time.perf_counter()
    try:
        conn.putrequest(method, target_path, skip_host=_has_header(send_headers, "Host"), skip_accept_encoding=True)
        if not _has_header(send_headers, "Host"):
            conn.putheader("Host", host_header)
        for k, v in send_headers:
            conn.putheader(k, v)
        conn.endheaders(message_body=body)
        resp = conn.getresponse()
        timing.ttfb_ms = (time.perf_counter() - t_send) * 1000.0
    except Exception:
        conn.close()
        raise

    return conn, resp, resolved_ip, timing, tls_info, req_started


def _compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _download_parallel_chunks(
    url: str,
    dest_path: Path,
    total_size: int,
    parts: int,
    headers: list[tuple[str, str]],
    timeout: float,
    family: Optional[int],
    insecure: bool,
    proxy: Optional[str],
    http10: bool,
    progress: Optional[ProgressCallback],
) -> tuple[int, str, float]:
    """Download a file using `parts` concurrent HTTP Range connections."""
    chunk_len = total_size // parts
    ranges: list[tuple[int, int]] = []
    for i in range(parts):
        start = i * chunk_len
        end = total_size - 1 if i == parts - 1 else (start + chunk_len - 1)
        ranges.append((start, end))

    lock = threading.Lock()
    received_total = 0
    started = time.perf_counter()
    tmpdir = Path(tempfile.mkdtemp(prefix="ip-fetch-"))

    def _fetch_part(idx: int, byte_range: tuple[int, int]) -> Path:
        nonlocal received_total
        start, end = byte_range
        part_path = tmpdir / f"part-{idx:03d}"
        part_headers = _set_header(headers, "Range", f"bytes={start}-{end}")
        part_headers = _set_header(part_headers, "Accept-Encoding", "identity")
        conn, resp, _ip, _timing, _tls, _s = _send_single_request(
            url,
            method="GET",
            headers=part_headers,
            body=None,
            timeout=timeout,
            family=family,
            insecure=insecure,
            proxy=proxy,
            http10=http10,
            allow_compression=False,
        )
        try:
            if resp.status != 206:
                raise OSError(f"Server did not honor Range request (HTTP {resp.status})")
            with part_path.open("wb") as out:
                while True:
                    chunk = resp.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    out.write(chunk)
                    with lock:
                        received_total += len(chunk)
                        if progress is not None:
                            elapsed = max(0.001, time.perf_counter() - started)
                            progress(received_total, total_size, received_total / elapsed)
        finally:
            conn.close()
        expected = end - start + 1
        actual = part_path.stat().st_size
        if actual != expected:
            raise OSError(f"Part {idx} size mismatch (expected {expected}, got {actual})")
        return part_path

    try:
        with ThreadPoolExecutor(max_workers=parts) as executor:
            part_paths = list(executor.map(lambda item: _fetch_part(item[0], item[1]), enumerate(ranges)))

        hasher = hashlib.sha256()
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with dest_path.open("wb") as merged:
            for p_path in part_paths:
                with p_path.open("rb") as part_file:
                    while True:
                        block = part_file.read(CHUNK_SIZE)
                        if not block:
                            break
                        merged.write(block)
                        hasher.update(block)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return received_total, hasher.hexdigest(), elapsed_ms
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def fetch_url(
    raw_url: str,
    method: Optional[str] = None,
    headers: Sequence[str] = (),
    query_params: Sequence[str] = (),
    data: Optional[str] = None,
    json_items: Sequence[str] = (),
    form_items: Sequence[str] = (),
    bearer: Optional[str] = None,
    basic: Optional[str] = None,
    cookie_store: Optional[CookieStore] = None,
    output_path: Optional[str] = None,
    remote_name: bool = False,
    resume: bool = False,
    parts: int = 0,  # 0 = auto (4 parts if >= 4 MiB & Accept-Ranges: bytes), 1 = single stream, >1 = explicit
    expected_sha256: Optional[str] = None,
    follow_redirects: bool = True,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    retries: int = DEFAULT_RETRIES,
    retry_delay: float = DEFAULT_RETRY_DELAY,
    timeout: float = DEFAULT_TIMEOUT,
    family: Optional[int] = None,
    insecure: bool = False,
    proxy: Optional[str] = None,
    http10: bool = False,
    do_audit: bool = False,
    do_info: bool = False,
    pick_expr: Optional[str] = None,
    progress: Optional[ProgressCallback] = None,
) -> FetchResult:
    """Execute an HTTP/HTTPS request with timing, redirects, retries, and download options."""
    try:
        current_url = build_request_url(raw_url, query_params=query_params)
        req_headers = parse_headers(headers)
        auth_header = build_auth_header(bearer=bearer, basic=basic)
        if auth_header is not None:
            req_headers = _set_header(req_headers, auth_header[0], auth_header[1])
        body_bytes, default_ctype = build_body(data=data, json_items=json_items, form_items=form_items)
        if default_ctype and not _has_header(req_headers, "Content-Type"):
            req_headers.append(("Content-Type", default_ctype))
    except RequestBuildError as exc:
        return FetchResult(url=raw_url, method=method or "GET", error=str(exc))

    active_method = (method or ("POST" if body_bytes is not None else "GET")).upper()
    initial_url = current_url
    redirects: list[RedirectHop] = []
    visited: set[str] = {current_url}
    overall_start = time.perf_counter()
    attempts_used = 0
    is_file_download = bool(output_path) or remote_name

    # Resume offset if downloading to an explicit existing file.
    resume_offset = 0
    if resume and output_path and Path(output_path).is_file():
        resume_offset = Path(output_path).stat().st_size

    try:
        while True:
            hop_headers = list(req_headers)
            if cookie_store is not None:
                cookie_val = cookie_store.header_for_url(current_url)
                if cookie_val and not _has_header(hop_headers, "Cookie"):
                    hop_headers.append(("Cookie", cookie_val))
            if resume_offset > 0 and active_method == "GET":
                hop_headers = _set_header(hop_headers, "Range", f"bytes={resume_offset}-")
                hop_headers = _set_header(hop_headers, "Accept-Encoding", "identity")

            last_exc: Optional[Exception] = None
            conn: Optional[http.client.HTTPConnection] = None
            resp: Optional[http.client.HTTPResponse] = None
            resolved_ip = ""
            timing = FetchTiming()
            tls_info: Optional[TlsSummary] = None
            req_started = time.perf_counter()

            for attempt in range(retries + 1):
                attempts_used += 1
                try:
                    conn, resp, resolved_ip, timing, tls_info, req_started = _send_single_request(
                        current_url,
                        method=active_method,
                        headers=hop_headers,
                        body=body_bytes,
                        timeout=timeout,
                        family=family,
                        insecure=insecure,
                        proxy=proxy,
                        http10=http10,
                        allow_compression=not (is_file_download and (resume_offset > 0 or parts > 1)),
                    )
                    last_exc = None
                    if resp.status in RETRYABLE_STATUS_CODES and attempt < retries:
                        retry_after = _parse_retry_after(resp.getheader("Retry-After"))
                        conn.close()
                        conn = None
                        resp = None
                        wait_s = (
                            retry_after
                            if retry_after is not None
                            else min(30.0, retry_delay * (2 ** attempt)) * random.uniform(0.8, 1.2)
                        )
                        time.sleep(wait_s)
                        continue
                    break
                except (OSError, http.client.HTTPException) as exc:
                    if conn is not None:
                        conn.close()
                        conn = None
                    last_exc = exc
                    if attempt < retries:
                        wait_s = min(30.0, retry_delay * (2 ** attempt)) * random.uniform(0.8, 1.2)
                        time.sleep(wait_s)
                        continue

            if last_exc is not None or resp is None or conn is None:
                return FetchResult(
                    url=initial_url,
                    final_url=current_url,
                    method=active_method,
                    redirects=redirects,
                    attempts=attempts_used,
                    error=str(last_exc or "Request failed"),
                )

            resp_headers = resp.getheaders()
            if cookie_store is not None:
                cookie_store.store_from_headers(current_url, resp_headers)

            # Follow redirects when enabled.
            if follow_redirects and resp.status in REDIRECT_STATUS_CODES:
                location = resp.getheader("Location")
                if location:
                    hop_elapsed = (time.perf_counter() - req_started) * 1000.0
                    conn.close()
                    next_url = urljoin(current_url, location)
                    redirects.append(
                        RedirectHop(
                            url=current_url,
                            status_code=resp.status,
                            location=next_url,
                            elapsed_ms=hop_elapsed,
                        )
                    )
                    if len(redirects) > max_redirects:
                        return FetchResult(
                            url=initial_url,
                            final_url=next_url,
                            method=active_method,
                            redirects=redirects,
                            attempts=attempts_used,
                            error=f"Exceeded max redirects ({max_redirects})",
                        )
                    if next_url in visited:
                        return FetchResult(
                            url=initial_url,
                            final_url=next_url,
                            method=active_method,
                            redirects=redirects,
                            attempts=attempts_used,
                            error=f"Redirect loop detected at {next_url}",
                        )
                    visited.add(next_url)
                    if _origin_key(next_url) != _origin_key(current_url):
                        req_headers = _strip_sensitive_headers(req_headers)
                    if resp.status == 303 or (resp.status in (301, 302) and active_method == "POST"):
                        active_method = "GET"
                        body_bytes = None
                        req_headers = [(k, v) for k, v in req_headers if k.lower() not in ("content-length", "content-type")]
                    current_url = next_url
                    continue

            # Final response handling.
            status_code = resp.status
            reason = resp.reason
            http_version = _format_http_version(resp.version)
            content_type = resp.getheader("Content-Type")
            content_encoding = resp.getheader("Content-Encoding")
            content_disposition = resp.getheader("Content-Disposition")
            cl_raw = resp.getheader("Content-Length")
            content_length = int(cl_raw) if (cl_raw and cl_raw.isdigit()) else None
            accept_ranges = "bytes" in (resp.getheader("Accept-Ranges") or "").lower()

            result = FetchResult(
                url=initial_url,
                final_url=current_url,
                method=active_method,
                status_code=status_code,
                reason=reason,
                http_version=http_version,
                resolved_ip=resolved_ip,
                headers=resp_headers,
                redirects=redirects,
                timing=timing,
                content_type=content_type,
                content_encoding=content_encoding,
                content_length=content_length,
                tls_info=tls_info,
                attempts=attempts_used,
            )

            # Decide file destination if saving to disk.
            dest_path: Optional[Path] = None
            if output_path:
                dest_path = Path(output_path)
            elif remote_name:
                dest_path = Path(derive_download_filename(current_url, content_disposition))

            # Parallel multi-part download path (when saving fresh GET 200 and server supports byte ranges).
            use_parts = 1
            if (
                dest_path is not None
                and active_method == "GET"
                and status_code == 200
                and resume_offset == 0
                and accept_ranges
                and content_length is not None
                and not content_encoding
            ):
                if parts == 0 and content_length >= AUTO_PARALLEL_THRESHOLD:
                    use_parts = 4
                elif parts > 1 and content_length >= EXPLICIT_PARALLEL_THRESHOLD:
                    use_parts = parts

            t_body = time.perf_counter()
            if use_parts > 1 and dest_path is not None and content_length is not None:
                conn.close()
                try:
                    total_dl, digest, dl_ms = _download_parallel_chunks(
                        current_url,
                        dest_path=dest_path,
                        total_size=content_length,
                        parts=use_parts,
                        headers=hop_headers,
                        timeout=timeout,
                        family=family,
                        insecure=insecure,
                        proxy=proxy,
                        http10=http10,
                        progress=progress,
                    )
                    result.downloaded_bytes = total_dl
                    result.saved_path = str(dest_path)
                    result.sha256 = digest
                    result.parts_used = use_parts
                    timing.download_ms = dl_ms
                except OSError:
                    # Graceful single-stream fallback.
                    use_parts = 1
                    conn, resp, resolved_ip, timing, tls_info, _s = _send_single_request(
                        current_url,
                        method="GET",
                        headers=_set_header(hop_headers, "Accept-Encoding", "identity"),
                        body=None,
                        timeout=timeout,
                        family=family,
                        insecure=insecure,
                        proxy=proxy,
                        http10=http10,
                        allow_compression=False,
                    )
                    t_body = time.perf_counter()

            if use_parts == 1:
                try:
                    if active_method == "HEAD":
                        result.downloaded_bytes = 0
                    elif dest_path is not None:
                        if status_code == 416 and resume_offset > 0:
                            result.saved_path = str(dest_path)
                            result.resumed_from = resume_offset
                            result.downloaded_bytes = resume_offset
                            result.sha256 = _compute_file_sha256(dest_path)
                        else:
                            append_mode = status_code == 206 and resume_offset > 0
                            dest_path.parent.mkdir(parents=True, exist_ok=True)
                            mode = "ab" if append_mode else "wb"
                            if append_mode:
                                result.resumed_from = resume_offset
                            written = 0
                            total_expected = (content_length + resume_offset) if (append_mode and content_length is not None) else content_length
                            hasher = hashlib.sha256()
                            with dest_path.open(mode) as out_file:
                                while True:
                                    chunk = resp.read(CHUNK_SIZE)
                                    if not chunk:
                                        break
                                    out_file.write(chunk)
                                    hasher.update(chunk)
                                    written += len(chunk)
                                    if progress is not None:
                                        elapsed = max(0.001, time.perf_counter() - t_body)
                                        shown = written + (resume_offset if append_mode else 0)
                                        progress(shown, total_expected, written / elapsed)
                            result.saved_path = str(dest_path)
                            result.downloaded_bytes = written + (resume_offset if append_mode else 0)
                            result.sha256 = _compute_file_sha256(dest_path) if append_mode else hasher.hexdigest()
                    else:
                        chunks: list[bytes] = []
                        received = 0
                        while True:
                            chunk = resp.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            chunks.append(chunk)
                            received += len(chunk)
                            if progress is not None:
                                elapsed = max(0.001, time.perf_counter() - t_body)
                                progress(received, content_length, received / elapsed)
                        raw_body = b"".join(chunks)
                        decoded = _decompress_bytes(raw_body, content_encoding)
                        result.downloaded_bytes = len(raw_body)
                        result.body_bytes = decoded
                        result.sha256 = hashlib.sha256(decoded).hexdigest()
                finally:
                    conn.close()
                timing.download_ms = (time.perf_counter() - t_body) * 1000.0

            timing.total_ms = (time.perf_counter() - overall_start) * 1000.0
            if timing.download_ms and timing.download_ms > 0 and result.downloaded_bytes > 0:
                timing.bytes_per_sec = result.downloaded_bytes / (timing.download_ms / 1000.0)

            # Integrity check if requested.
            if expected_sha256:
                expected_clean = expected_sha256.strip().lower().replace(":", "")
                actual_clean = (result.sha256 or "").lower()
                result.checksum_ok = actual_clean == expected_clean

            # Optional JSON path extraction.
            if pick_expr and result.body_bytes:
                try:
                    parsed_json = json.loads(result.body_bytes.decode("utf-8"))
                    result.picked_value = pick_json_path(parsed_json, pick_expr)
                    result.has_picked = True
                except (UnicodeDecodeError, json.JSONDecodeError, KeyError, IndexError, RequestBuildError) as exc:
                    result.error = f"--pick failed: {exc}"

            # Optional security header audit.
            if do_audit:
                is_https = urlparse(current_url).scheme == "https"
                result.audit = audit_security_headers(resp_headers, is_https=is_https)

            # Optional GeoIP context.
            if do_info and resolved_ip:
                result.geo = lookup_geo_info(resolved_ip)

            return result
    except (OSError, ssl.SSLError, http.client.HTTPException, zlib.error) as exc:
        return FetchResult(
            url=initial_url,
            final_url=current_url,
            method=active_method,
            redirects=redirects,
            attempts=attempts_used,
            error=str(exc),
        )


def fetch_targets(
    urls: Sequence[str],
    workers: int = 4,
    **kwargs: Any,
) -> list[FetchResult]:
    """Fetch multiple URLs concurrently while preserving input order."""
    cleaned = [u.strip() for u in urls if u.strip()]
    if not cleaned:
        return []
    if len(cleaned) == 1:
        return [fetch_url(cleaned[0], **kwargs)]
    pool_size = max(1, min(workers, len(cleaned)))
    with ThreadPoolExecutor(max_workers=pool_size) as executor:
        return list(executor.map(lambda u: fetch_url(u, **kwargs), cleaned))
