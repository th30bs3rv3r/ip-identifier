"""Request building, JSONPath-lite extraction, security audit, cookies, and GeoIP."""

from __future__ import annotations

import base64
from http.cookiejar import Cookie, MozillaCookieJar
import ipaddress
import json
import mimetypes
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Optional, Sequence
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse
from urllib.request import Request, urlopen
import uuid

from . import __version__
from .models import GeoSummary, SecurityAudit

_WINDOWS_BAD_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_PICK_TOKEN_RE = re.compile(r'\.?([^.\[\]]+)|\[(\d+|"[^"]*"|\'[^\']*\')\]')


class RequestBuildError(Exception):
    """Raised when user-supplied URL, header, body, or selector is invalid."""


def build_request_url(raw_url: str, query_params: Sequence[str] = ()) -> str:
    """Normalize a URL (adding scheme if omitted) and append query parameters."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise RequestBuildError("URL cannot be empty")

    if "://" not in cleaned:
        host_guess = cleaned.split("/", 1)[0].split("?", 1)[0]
        if host_guess.startswith("["):
            host_only = host_guess[1:].split("]", 1)[0]
        elif ":" in host_guess:
            host_only = host_guess.rsplit(":", 1)[0]
        else:
            host_only = host_guess
        is_local = host_only.lower() == "localhost"
        if not is_local:
            try:
                ip_obj = ipaddress.ip_address(host_only)
                is_local = ip_obj.is_loopback or ip_obj.is_private
            except ValueError:
                pass
        scheme = "http" if is_local else "https"
        cleaned = f"{scheme}://{cleaned}"

    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https"):
        raise RequestBuildError(f"Unsupported URL scheme: {parsed.scheme!r} (only http and https are supported)")
    if not parsed.hostname:
        raise RequestBuildError(f"Invalid URL (missing hostname): {raw_url!r}")

    if query_params:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        for item in query_params:
            if "=" not in item:
                pairs.append((item, ""))
            else:
                k, v = item.split("=", 1)
                pairs.append((k, v))
        new_query = urlencode(pairs, doseq=True)
        parsed = parsed._replace(query=new_query)

    if not parsed.path:
        parsed = parsed._replace(path="/")

    return urlunparse(parsed)


def parse_headers(raw_headers: Sequence[str]) -> list[tuple[str, str]]:
    """Parse 'Key: Value' header strings with CRLF injection protection."""
    parsed: list[tuple[str, str]] = []
    for raw in raw_headers:
        if "\r" in raw or "\n" in raw:
            raise RequestBuildError(f"Invalid header (contains newline): {raw!r}")
        if ":" not in raw:
            raise RequestBuildError(f"Invalid header format (expected 'Key: Value'): {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        if not name:
            raise RequestBuildError(f"Empty header name in {raw!r}")
        parsed.append((name, value.strip()))
    return parsed


def build_auth_header(bearer: Optional[str] = None, basic: Optional[str] = None) -> Optional[tuple[str, str]]:
    if bearer:
        return ("Authorization", f"Bearer {bearer.strip()}")
    if basic:
        if ":" not in basic:
            raise RequestBuildError("Invalid --basic value (expected 'user:password')")
        encoded = base64.b64encode(basic.encode("utf-8")).decode("ascii")
        return ("Authorization", f"Basic {encoded}")
    return None


def _coerce_json_scalar(raw: str) -> Any:
    lower = raw.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower == "null":
        return None
    if raw and raw[0] in "{[\"":
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return raw
    try:
        if "." in raw:
            return float(raw)
        return int(raw)
    except ValueError:
        return raw


def _read_data_source(spec: str) -> bytes:
    if spec == "-":
        return sys.stdin.buffer.read()
    if spec.startswith("@"):
        path = Path(spec[1:])
        if not path.is_file():
            raise RequestBuildError(f"Input file not found: {spec[1:]}")
        return path.read_bytes()
    return spec.encode("utf-8")


def _build_multipart_body(fields: Sequence[str]) -> tuple[bytes, str]:
    boundary = f"----ipfetch{uuid.uuid4().hex}"
    chunks: list[bytes] = []

    for item in fields:
        if "=" not in item:
            raise RequestBuildError(f"Invalid --form field (expected 'key=value' or 'key=@file'): {item!r}")
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise RequestBuildError(f"Empty form field name in {item!r}")
        if value.startswith("@"):
            file_path = Path(value[1:])
            if not file_path.is_file():
                raise RequestBuildError(f"Upload file not found: {value[1:]}")
            filename = sanitize_filename(file_path.name)
            ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
            file_bytes = file_path.read_bytes()
            chunks.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{key}"; filename="{filename}"\r\n'
                f"Content-Type: {ctype}\r\n\r\n".encode("utf-8")
            )
            chunks.append(file_bytes)
            chunks.append(b"\r\n")
        else:
            chunks.append(
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{key}"\r\n\r\n'
                f"{value}\r\n".encode("utf-8")
            )

    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def build_body(
    data: Optional[str] = None,
    json_items: Sequence[str] = (),
    form_items: Sequence[str] = (),
) -> tuple[Optional[bytes], Optional[str]]:
    """Build request body bytes and default Content-Type header if applicable."""
    modes = sum(bool(x) for x in (data is not None, bool(json_items), bool(form_items)))
    if modes > 1:
        raise RequestBuildError("Use only one of --data, --json-data, or --form")

    if form_items:
        return _build_multipart_body(form_items)

    if json_items:
        if len(json_items) == 1 and (
            json_items[0].startswith("@")
            or json_items[0] == "-"
            or json_items[0].lstrip().startswith(("{", "["))
        ):
            raw = _read_data_source(json_items[0])
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RequestBuildError(f"Invalid JSON input: {exc}") from exc
            return json.dumps(parsed).encode("utf-8"), "application/json"

        payload: dict[str, Any] = {}
        for item in json_items:
            if "=" not in item:
                raise RequestBuildError(f"Invalid --json-data item (expected 'key=value' or JSON): {item!r}")
            k, v = item.split("=", 1)
            payload[k.strip()] = _coerce_json_scalar(v)
        return json.dumps(payload).encode("utf-8"), "application/json"

    if data is not None:
        raw = _read_data_source(data)
        return raw, "application/x-www-form-urlencoded"

    return None, None


def sanitize_filename(name: str, fallback: str = "index.html") -> str:
    """Strip path traversal components and Windows-invalid filename characters."""
    base = unquote(name).replace("\\", "/").split("/")[-1]
    base = _WINDOWS_BAD_CHARS.sub("_", base).strip(" .")
    if not base or base in (".", ".."):
        return fallback
    return base[:200]


def derive_download_filename(url: str, content_disposition: Optional[str] = None) -> str:
    """Derive a safe local filename from Content-Disposition or the URL path."""
    if content_disposition:
        # RFC 5987 filename*=UTF-8''...
        m_ext = re.search(r"filename\*\s*=\s*(?:[A-Za-z0-9-]+'[^']*')?([^;\r\n]+)", content_disposition, re.IGNORECASE)
        if m_ext:
            candidate = m_ext.group(1).strip().strip('"')
            if candidate:
                return sanitize_filename(candidate)
        m_std = re.search(r'filename\s*=\s*"([^"]+)"|filename\s*=\s*([^;\r\n]+)', content_disposition, re.IGNORECASE)
        if m_std:
            candidate = (m_std.group(1) or m_std.group(2) or "").strip().strip('"')
            if candidate:
                return sanitize_filename(candidate)

    parsed = urlparse(url)
    path_name = parsed.path.rstrip("/").split("/")[-1]
    if path_name:
        return sanitize_filename(path_name)
    return "index.html"


def pick_json_path(data: Any, expr: str) -> Any:
    """Lightweight JSON selector supporting dot keys, array indices, and quoted keys."""
    if not expr or not expr.strip():
        raise RequestBuildError("--pick expression cannot be empty")
    current = data
    pos = 0
    expr = expr.strip()
    while pos < len(expr):
        match = _PICK_TOKEN_RE.match(expr, pos)
        if not match:
            raise RequestBuildError(f"Invalid --pick syntax near {expr[pos:]!r}")
        pos = match.end()
        key_token, bracket_token = match.group(1), match.group(2)
        if bracket_token is not None:
            if bracket_token.startswith(('"', "'")):
                key = bracket_token[1:-1]
                if not isinstance(current, dict) or key not in current:
                    raise KeyError(f"Key {key!r} not found")
                current = current[key]
            else:
                idx = int(bracket_token)
                if not isinstance(current, list) or idx >= len(current):
                    raise IndexError(f"Index [{idx}] out of range")
                current = current[idx]
        else:
            assert key_token is not None
            if not isinstance(current, dict) or key_token not in current:
                raise KeyError(f"Key {key_token!r} not found")
            current = current[key_token]
    return current


def audit_security_headers(headers: Sequence[tuple[str, str]], is_https: bool) -> SecurityAudit:
    """Audit common HTTP security response headers and assign a grade (A-F)."""
    hmap: dict[str, str] = {}
    for k, v in headers:
        hmap[k.lower()] = v

    rules: list[tuple[str, int, bool, str]] = [
        ("Strict-Transport-Security", 20, is_https, "Enforces HTTPS connections"),
        ("Content-Security-Policy", 25, True, "Restricts script/resource origins against XSS"),
        ("X-Content-Type-Options", 15, True, "Prevents MIME-type sniffing ('nosniff')"),
        ("X-Frame-Options", 10, True, "Protects against clickjacking"),
        ("Referrer-Policy", 10, True, "Controls Referer header leakage"),
        ("Permissions-Policy", 10, True, "Restricts browser APIs"),
        ("Cross-Origin-Opener-Policy", 5, True, "Isolates browsing context"),
        ("Cross-Origin-Resource-Policy", 5, True, "Restricts cross-origin resource embedding"),
    ]

    checks: list[dict[str, Any]] = []
    score = 0
    for header_name, weight, applies, desc in rules:
        value = hmap.get(header_name.lower())
        if not applies:
            checks.append({"header": header_name, "present": False, "status": "n/a", "detail": "HTTP only"})
            continue
        if value:
            ok = True
            detail = value
            if header_name == "X-Content-Type-Options" and "nosniff" not in value.lower():
                ok = False
                detail = f"{value} (expected 'nosniff')"
            if ok:
                score += weight
            checks.append({"header": header_name, "present": True, "status": "pass" if ok else "warn", "detail": detail})
        else:
            checks.append({"header": header_name, "present": False, "status": "missing", "detail": desc})

    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return SecurityAudit(grade=grade, score=score, checks=checks)


class CookieStore:
    """Minimal cookie jar supporting Netscape/Mozilla cookie files."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self.jar = MozillaCookieJar(path) if path else MozillaCookieJar()
        if path and Path(path).is_file():
            try:
                self.jar.load(ignore_discard=True, ignore_expires=True)
            except (OSError, ValueError):
                pass

    def header_for_url(self, url: str) -> Optional[str]:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        is_https = parsed.scheme == "https"
        now = time.time()
        matched: list[str] = []
        for cookie in self.jar:
            if cookie.expires is not None and cookie.expires < now:
                continue
            if cookie.secure and not is_https:
                continue
            cdom = cookie.domain.lstrip(".").lower()
            if cdom and not (host == cdom or host.endswith("." + cdom)):
                continue
            cpath = cookie.path or "/"
            if not path.startswith(cpath):
                continue
            matched.append(f"{cookie.name}={cookie.value}")
        return "; ".join(matched) if matched else None

    def store_from_headers(self, url: str, headers: Sequence[tuple[str, str]]) -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        for name, val in headers:
            if name.lower() != "set-cookie":
                continue
            parts = [p.strip() for p in val.split(";")]
            if not parts or "=" not in parts[0]:
                continue
            cname, cval = parts[0].split("=", 1)
            domain = host
            path = "/"
            secure = False
            expires: Optional[int] = None
            for attr in parts[1:]:
                low = attr.lower()
                if low == "secure":
                    secure = True
                elif low.startswith("domain="):
                    domain = attr.split("=", 1)[1].strip() or host
                elif low.startswith("path="):
                    path = attr.split("=", 1)[1].strip() or "/"
                elif low.startswith("max-age="):
                    try:
                        expires = int(time.time()) + int(attr.split("=", 1)[1].strip())
                    except ValueError:
                        pass
            cookie = Cookie(
                version=0,
                name=cname.strip(),
                value=cval.strip(),
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=bool(domain),
                domain_initial_dot=domain.startswith("."),
                path=path,
                path_specified=True,
                secure=secure,
                expires=expires,
                discard=expires is None,
                comment=None,
                comment_url=None,
                rest={},
            )
            self.jar.set_cookie(cookie)

    def save(self) -> None:
        if self.path:
            try:
                self.jar.save(self.path, ignore_discard=True, ignore_expires=True)
            except OSError:
                pass


def lookup_geo_info(ip_text: str, timeout: float = 4.0) -> Optional[GeoSummary]:
    """Optional non-fatal GeoIP/ASN lookup for public server IPs."""
    try:
        ip_obj = ipaddress.ip_address(ip_text)
        if not ip_obj.is_global:
            return None
    except ValueError:
        return None

    headers = {"Accept": "application/json", "User-Agent": f"ip-fetch/{__version__}"}
    # Try ip-api.com first, then ipwho.is HTTPS fallback.
    try:
        req = Request(
            f"http://ip-api.com/json/{ip_text}?fields=status,countryCode,city,asname,as,isp,query",
            headers=headers,
        )
        with urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if data.get("status") == "success":
            asn_raw = str(data.get("as") or "").split()[0] if data.get("as") else None
            as_name = str(data.get("asname") or "").strip() or None
            asn = f"{asn_raw} {as_name}".strip() if (asn_raw or as_name) else None
            return GeoSummary(
                ip=ip_text,
                country_code=data.get("countryCode") or None,
                city=data.get("city") or None,
                asn=asn,
                isp=data.get("isp") or None,
            )
    except Exception:
        pass

    try:
        req = Request(f"https://ipwho.is/{ip_text}", headers=headers)
        with urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if data.get("success") is True:
            conn = data.get("connection") or {}
            asn = f"AS{conn['asn']}" if conn.get("asn") else None
            return GeoSummary(
                ip=ip_text,
                country_code=data.get("country_code") or None,
                city=data.get("city") or None,
                asn=asn,
                isp=conn.get("isp") or None,
            )
    except Exception:
        pass

    return None
