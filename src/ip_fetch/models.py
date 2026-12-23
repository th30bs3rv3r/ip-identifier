"""Data models for ip-fetch responses, timing, redirects, TLS, and audits."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Optional


@dataclass
class FetchTiming:
    """Per-phase HTTP/HTTPS timing waterfall in milliseconds."""

    dns_ms: Optional[float] = None
    tcp_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    ttfb_ms: Optional[float] = None
    download_ms: Optional[float] = None
    total_ms: Optional[float] = None
    bytes_per_sec: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dns_ms": round(self.dns_ms, 2) if self.dns_ms is not None else None,
            "tcp_ms": round(self.tcp_ms, 2) if self.tcp_ms is not None else None,
            "tls_ms": round(self.tls_ms, 2) if self.tls_ms is not None else None,
            "ttfb_ms": round(self.ttfb_ms, 2) if self.ttfb_ms is not None else None,
            "download_ms": round(self.download_ms, 2) if self.download_ms is not None else None,
            "total_ms": round(self.total_ms, 2) if self.total_ms is not None else None,
            "bytes_per_sec": round(self.bytes_per_sec, 1) if self.bytes_per_sec is not None else None,
        }


@dataclass
class RedirectHop:
    """Single redirect hop recorded during a request."""

    url: str
    status_code: int
    location: str
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status_code": self.status_code,
            "location": self.location,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


@dataclass
class TlsSummary:
    """Compact TLS connection and certificate summary."""

    version: Optional[str] = None
    cipher: Optional[str] = None
    cipher_bits: Optional[int] = None
    alpn: Optional[str] = None
    issuer: Optional[str] = None
    subject: Optional[str] = None
    expires: Optional[str] = None
    days_remaining: Optional[int] = None
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GeoSummary:
    """Compact GeoIP/ASN summary for the resolved server IP."""

    ip: str
    country_code: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    isp: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityAudit:
    """HTTP response security header audit result."""

    grade: str
    score: int
    checks: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "grade": self.grade,
            "score": self.score,
            "checks": list(self.checks),
        }


@dataclass
class FetchResult:
    """Complete result for an HTTP/HTTPS fetch or download."""

    url: str
    final_url: Optional[str] = None
    method: str = "GET"
    status_code: Optional[int] = None
    reason: Optional[str] = None
    http_version: Optional[str] = None
    resolved_ip: Optional[str] = None
    headers: list[tuple[str, str]] = field(default_factory=list)
    redirects: list[RedirectHop] = field(default_factory=list)
    timing: FetchTiming = field(default_factory=FetchTiming)
    content_type: Optional[str] = None
    content_encoding: Optional[str] = None
    content_length: Optional[int] = None
    downloaded_bytes: int = 0
    saved_path: Optional[str] = None
    sha256: Optional[str] = None
    checksum_ok: Optional[bool] = None
    resumed_from: int = 0
    parts_used: int = 1
    tls_info: Optional[TlsSummary] = None
    geo: Optional[GeoSummary] = None
    audit: Optional[SecurityAudit] = None
    picked_value: Any = None
    has_picked: bool = False
    body_bytes: bytes = b""
    error: Optional[str] = None
    attempts: int = 1

    def get_header(self, name: str) -> Optional[str]:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return None

    def is_ok(self, fail_on_http_error: bool = False) -> bool:
        if self.error is not None:
            return False
        if self.checksum_ok is False:
            return False
        if fail_on_http_error and self.status_code is not None and self.status_code >= 400:
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        header_map: dict[str, Any] = {}
        for k, v in self.headers:
            if k in header_map:
                if isinstance(header_map[k], list):
                    header_map[k].append(v)
                else:
                    header_map[k] = [header_map[k], v]
            else:
                header_map[k] = v
        data: dict[str, Any] = {
            "url": self.url,
            "final_url": self.final_url,
            "method": self.method,
            "status_code": self.status_code,
            "reason": self.reason,
            "http_version": self.http_version,
            "resolved_ip": self.resolved_ip,
            "attempts": self.attempts,
            "headers": header_map,
            "redirects": [r.to_dict() for r in self.redirects],
            "timing": self.timing.to_dict(),
            "content_type": self.content_type,
            "content_encoding": self.content_encoding,
            "content_length": self.content_length,
            "downloaded_bytes": self.downloaded_bytes,
            "saved_path": self.saved_path,
            "sha256": self.sha256,
            "checksum_ok": self.checksum_ok,
            "resumed_from": self.resumed_from,
            "parts_used": self.parts_used,
            "tls": self.tls_info.to_dict() if self.tls_info else None,
            "geo": self.geo.to_dict() if self.geo else None,
            "audit": self.audit.to_dict() if self.audit else None,
            "error": self.error,
        }
        if self.has_picked:
            data["picked"] = self.picked_value
        return data
