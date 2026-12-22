"""Data models and offline IP classification helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
from typing import Any, Optional, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

CSV_FIELDS = (
    "target",
    "query",
    "status",
    "provider",
    "ip_version",
    "ip_scope",
    "hostname",
    "continent",
    "continent_code",
    "country",
    "country_code",
    "region",
    "region_name",
    "city",
    "district",
    "zip_code",
    "latitude",
    "longitude",
    "timezone",
    "utc_offset",
    "currency",
    "isp",
    "org",
    "asn",
    "as_name",
    "reverse_dns",
    "mobile",
    "proxy",
    "hosting",
    "error",
)

TRACE_CSV_FIELDS = (
    "target",
    "resolved_ip",
    "ttl",
    "primary_ip",
    "ips",
    "hostname",
    "ip_scope",
    "sent",
    "received",
    "loss_pct",
    "min_ms",
    "avg_ms",
    "max_ms",
    "jitter_ms",
    "country_code",
    "country",
    "city",
    "asn",
    "isp",
    "anomalies",
)

PING_CSV_FIELDS = (
    "target",
    "resolved_ip",
    "ip_version",
    "method",
    "sent",
    "received",
    "loss_pct",
    "min_ms",
    "avg_ms",
    "max_ms",
    "jitter_ms",
    "p50_ms",
    "p95_ms",
    "p99_ms",
    "country_code",
    "city",
    "asn",
    "isp",
    "error",
)

DNS_CSV_FIELDS = (
    "query",
    "rtype",
    "server",
    "transport",
    "rcode",
    "elapsed_ms",
    "name",
    "ttl",
    "priority",
    "value",
    "error",
)

TLS_CSV_FIELDS = (
    "target",
    "host",
    "port",
    "resolved_ip",
    "verified",
    "verify_error",
    "tls_version",
    "cipher_name",
    "cipher_bits",
    "alpn",
    "dns_ms",
    "tcp_ms",
    "tls_ms",
    "total_ms",
    "cert_status",
    "subject_cn",
    "issuer_cn",
    "not_before",
    "not_after",
    "days_remaining",
    "self_signed",
    "hostname_matched",
    "sha256_fingerprint",
    "sans",
    "error",
)


@dataclass
class IPResult:
    """Normalized geolocation and network lookup result."""

    target: str
    status: str = "success"
    provider: Optional[str] = None
    query: Optional[str] = None
    ip_version: Optional[int] = None
    ip_scope: Optional[str] = None
    hostname: Optional[str] = None
    continent: Optional[str] = None
    continent_code: Optional[str] = None
    country: Optional[str] = None
    country_code: Optional[str] = None
    region: Optional[str] = None
    region_name: Optional[str] = None
    city: Optional[str] = None
    district: Optional[str] = None
    zip_code: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    timezone: Optional[str] = None
    utc_offset: Optional[str] = None
    currency: Optional[str] = None
    isp: Optional[str] = None
    org: Optional[str] = None
    asn: Optional[str] = None
    as_name: Optional[str] = None
    reverse_dns: Optional[str] = None
    mobile: Optional[bool] = None
    proxy: Optional[bool] = None
    hosting: Optional[bool] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.status == "success"

    @property
    def map_url(self) -> Optional[str]:
        if self.latitude is None or self.longitude is None:
            return None
        return (
            f"https://www.openstreetmap.org/"
            f"?mlat={self.latitude}&mlon={self.longitude}#map=12/{self.latitude}/{self.longitude}"
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_csv_row(self) -> dict[str, Any]:
        data = self.to_dict()
        return {field_name: "" if data.get(field_name) is None else data[field_name] for field_name in CSV_FIELDS}


@dataclass
class ProbeSample:
    """Single TTL-limited probe result."""

    seq: int
    ip: Optional[str] = None
    rtt_ms: Optional[float] = None
    status: str = "timeout"  # "reply", "destination", "timeout", "unreachable"


@dataclass
class HopResult:
    """Aggregated statistics and metadata for a single traceroute TTL."""

    ttl: int
    ips: list[str] = field(default_factory=list)
    primary_ip: Optional[str] = None
    hostname: Optional[str] = None
    ip_scope: Optional[str] = None
    sent: int = 0
    received: int = 0
    loss_pct: float = 100.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    geo: Optional[IPResult] = None
    anomalies: list[str] = field(default_factory=list)
    probes: list[ProbeSample] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ttl": self.ttl,
            "ips": list(self.ips),
            "primary_ip": self.primary_ip,
            "hostname": self.hostname,
            "ip_scope": self.ip_scope,
            "sent": self.sent,
            "received": self.received,
            "loss_pct": round(self.loss_pct, 1),
            "min_ms": round(self.min_ms, 2) if self.min_ms is not None else None,
            "avg_ms": round(self.avg_ms, 2) if self.avg_ms is not None else None,
            "max_ms": round(self.max_ms, 2) if self.max_ms is not None else None,
            "jitter_ms": round(self.jitter_ms, 2) if self.jitter_ms is not None else None,
            "geo": self.geo.to_dict() if self.geo is not None else None,
            "anomalies": list(self.anomalies),
            "probes": [
                {
                    "seq": p.seq,
                    "ip": p.ip,
                    "rtt_ms": round(p.rtt_ms, 2) if p.rtt_ms is not None else None,
                    "status": p.status,
                }
                for p in self.probes
            ],
        }


@dataclass
class TcpCheckResult:
    """Result of a TCP destination reachability probe."""

    host: str
    ip: str
    port: int
    reachable: bool
    rtt_ms: Optional[float] = None
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "ip": self.ip,
            "port": self.port,
            "reachable": self.reachable,
            "rtt_ms": round(self.rtt_ms, 2) if self.rtt_ms is not None else None,
            "error": self.error,
        }


@dataclass
class TraceResult:
    """Complete result for a traceroute run."""

    target: str
    resolved_ip: Optional[str] = None
    ip_version: Optional[int] = None
    method: str = "unknown"
    reached: bool = False
    max_hops: int = 30
    probes_per_hop: int = 3
    rounds: int = 1
    elapsed_ms: float = 0.0
    hops: list[HopResult] = field(default_factory=list)
    countries: list[str] = field(default_factory=list)
    asns: list[str] = field(default_factory=list)
    bottleneck_ttl: Optional[int] = None
    loops: list[dict[str, Any]] = field(default_factory=list)
    tcp_check: Optional[TcpCheckResult] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "ip_version": self.ip_version,
            "method": self.method,
            "reached": self.reached,
            "max_hops": self.max_hops,
            "probes_per_hop": self.probes_per_hop,
            "rounds": self.rounds,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "countries": list(self.countries),
            "asns": list(self.asns),
            "bottleneck_ttl": self.bottleneck_ttl,
            "loops": list(self.loops),
            "tcp_check": self.tcp_check.to_dict() if self.tcp_check is not None else None,
            "error": self.error,
            "hops": [h.to_dict() for h in self.hops],
        }

    def to_csv_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for hop in self.hops:
            geo = hop.geo
            rows.append(
                {
                    "target": self.target,
                    "resolved_ip": self.resolved_ip or "",
                    "ttl": hop.ttl,
                    "primary_ip": hop.primary_ip or "",
                    "ips": ";".join(hop.ips),
                    "hostname": hop.hostname or "",
                    "ip_scope": hop.ip_scope or "",
                    "sent": hop.sent,
                    "received": hop.received,
                    "loss_pct": round(hop.loss_pct, 1),
                    "min_ms": f"{hop.min_ms:.2f}" if hop.min_ms is not None else "",
                    "avg_ms": f"{hop.avg_ms:.2f}" if hop.avg_ms is not None else "",
                    "max_ms": f"{hop.max_ms:.2f}" if hop.max_ms is not None else "",
                    "jitter_ms": f"{hop.jitter_ms:.2f}" if hop.jitter_ms is not None else "",
                    "country_code": geo.country_code or "" if geo else "",
                    "country": geo.country or "" if geo else "",
                    "city": geo.city or "" if geo else "",
                    "asn": geo.asn or "" if geo else "",
                    "isp": geo.isp or "" if geo else "",
                    "anomalies": ",".join(hop.anomalies),
                }
            )
        return rows


def classify_ip(ip_obj: IPAddress) -> str:
    """Return a human-readable scope classification for an IP address."""
    if ip_obj.version == 4 and ip_obj in CGNAT_NETWORK:
        return "cgnat"
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_unspecified:
        return "unspecified"
    if ip_obj.is_link_local:
        return "link-local"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_private:
        return "private"
    if ip_obj.is_reserved:
        return "reserved"
    return "public"


def is_public_ip(ip_text: Optional[str]) -> bool:
    """Return True if `ip_text` is a valid publicly routable IP address."""
    if not ip_text:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    return classify_ip(ip_obj) == "public"


def format_utc_offset(seconds: Optional[int]) -> Optional[str]:
    """Convert a UTC offset in seconds (e.g. 19800) to '+05:30'."""
    if seconds is None or isinstance(seconds, bool):
        return None
    try:
        total = int(seconds)
    except (TypeError, ValueError):
        return None
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    hours, remainder = divmod(total, 3600)
    minutes = remainder // 60
    return f"UTC{sign}{hours:02d}:{minutes:02d}"


def build_local_result(
    target: str,
    ip_obj: IPAddress,
    hostname: Optional[str] = None,
) -> IPResult:
    """Build an offline lookup result for non-public IP addresses."""
    return IPResult(
        target=target,
        status="success",
        provider="local",
        query=str(ip_obj),
        ip_version=ip_obj.version,
        ip_scope=classify_ip(ip_obj),
        hostname=hostname,
    )


@dataclass
class PingSample:
    """Single ping echo/TCP probe sample."""

    seq: int
    rtt_ms: Optional[float] = None
    status: str = "timeout"  # "reply", "timeout", "unreachable"


@dataclass
class PingTargetResult:
    """Aggregated statistics for a pinged target."""

    target: str
    resolved_ip: Optional[str] = None
    ip_version: Optional[int] = None
    method: str = "unknown"
    sent: int = 0
    received: int = 0
    loss_pct: float = 100.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    p50_ms: Optional[float] = None
    p95_ms: Optional[float] = None
    p99_ms: Optional[float] = None
    geo: Optional[IPResult] = None
    error: Optional[str] = None
    samples: list[PingSample] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error is None and self.received > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip,
            "ip_version": self.ip_version,
            "method": self.method,
            "sent": self.sent,
            "received": self.received,
            "loss_pct": round(self.loss_pct, 1),
            "min_ms": round(self.min_ms, 2) if self.min_ms is not None else None,
            "avg_ms": round(self.avg_ms, 2) if self.avg_ms is not None else None,
            "max_ms": round(self.max_ms, 2) if self.max_ms is not None else None,
            "jitter_ms": round(self.jitter_ms, 2) if self.jitter_ms is not None else None,
            "p50_ms": round(self.p50_ms, 2) if self.p50_ms is not None else None,
            "p95_ms": round(self.p95_ms, 2) if self.p95_ms is not None else None,
            "p99_ms": round(self.p99_ms, 2) if self.p99_ms is not None else None,
            "geo": self.geo.to_dict() if self.geo is not None else None,
            "error": self.error,
            "samples": [
                {
                    "seq": s.seq,
                    "rtt_ms": round(s.rtt_ms, 2) if s.rtt_ms is not None else None,
                    "status": s.status,
                }
                for s in self.samples
            ],
        }

    def to_csv_row(self) -> dict[str, Any]:
        geo = self.geo
        return {
            "target": self.target,
            "resolved_ip": self.resolved_ip or "",
            "ip_version": self.ip_version or "",
            "method": self.method,
            "sent": self.sent,
            "received": self.received,
            "loss_pct": round(self.loss_pct, 1),
            "min_ms": f"{self.min_ms:.2f}" if self.min_ms is not None else "",
            "avg_ms": f"{self.avg_ms:.2f}" if self.avg_ms is not None else "",
            "max_ms": f"{self.max_ms:.2f}" if self.max_ms is not None else "",
            "jitter_ms": f"{self.jitter_ms:.2f}" if self.jitter_ms is not None else "",
            "p50_ms": f"{self.p50_ms:.2f}" if self.p50_ms is not None else "",
            "p95_ms": f"{self.p95_ms:.2f}" if self.p95_ms is not None else "",
            "p99_ms": f"{self.p99_ms:.2f}" if self.p99_ms is not None else "",
            "country_code": geo.country_code or "" if geo else "",
            "city": geo.city or "" if geo else "",
            "asn": geo.asn or "" if geo else "",
            "isp": geo.isp or "" if geo else "",
            "error": self.error or "",
        }


@dataclass
class DnsRecord:
    """Single parsed DNS resource record."""

    name: str
    rtype: str
    ttl: int
    value: str
    priority: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "rtype": self.rtype,
            "ttl": self.ttl,
            "value": self.value,
        }
        if self.priority is not None:
            data["priority"] = self.priority
        return data


@dataclass
class DnsQueryResult:
    """Result of a single DNS query against one resolver."""

    query: str
    rtype: str
    server: str
    transport: str = "udp"  # "udp", "tcp", "doh"
    rcode: str = "NOERROR"
    elapsed_ms: float = 0.0
    authoritative: bool = False
    truncated: bool = False
    records: list[DnsRecord] = field(default_factory=list)
    error: Optional[str] = None
    resolver_label: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.rcode == "NOERROR"

    def to_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "rtype": self.rtype,
            "server": self.server,
            "resolver_label": self.resolver_label,
            "transport": self.transport,
            "rcode": self.rcode,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "authoritative": self.authoritative,
            "truncated": self.truncated,
            "error": self.error,
            "records": [r.to_dict() for r in self.records],
        }

    def to_csv_rows(self) -> list[dict[str, Any]]:
        if not self.records:
            return [
                {
                    "query": self.query,
                    "rtype": self.rtype,
                    "server": self.server,
                    "transport": self.transport,
                    "rcode": self.rcode,
                    "elapsed_ms": f"{self.elapsed_ms:.2f}",
                    "name": "",
                    "ttl": "",
                    "priority": "",
                    "value": "",
                    "error": self.error or "",
                }
            ]
        return [
            {
                "query": self.query,
                "rtype": r.rtype,
                "server": self.server,
                "transport": self.transport,
                "rcode": self.rcode,
                "elapsed_ms": f"{self.elapsed_ms:.2f}",
                "name": r.name,
                "ttl": r.ttl,
                "priority": "" if r.priority is None else r.priority,
                "value": r.value,
                "error": self.error or "",
            }
            for r in self.records
        ]


@dataclass
class TlsTiming:
    """Timing breakdown for a TLS connection."""

    dns_ms: Optional[float] = None
    tcp_ms: Optional[float] = None
    tls_ms: Optional[float] = None
    total_ms: Optional[float] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dns_ms": round(self.dns_ms, 2) if self.dns_ms is not None else None,
            "tcp_ms": round(self.tcp_ms, 2) if self.tcp_ms is not None else None,
            "tls_ms": round(self.tls_ms, 2) if self.tls_ms is not None else None,
            "total_ms": round(self.total_ms, 2) if self.total_ms is not None else None,
        }


@dataclass
class TlsCertInfo:
    """Parsed metadata for a leaf TLS certificate."""

    subject_cn: Optional[str] = None
    subject_org: Optional[str] = None
    issuer_cn: Optional[str] = None
    issuer_org: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_remaining: Optional[int] = None
    serial_number: Optional[str] = None
    version: Optional[int] = None
    sha256_fingerprint: Optional[str] = None
    sans: list[str] = field(default_factory=list)
    hostname_matched: Optional[bool] = None
    self_signed: Optional[bool] = None
    status: str = "unverified"  # "valid", "expiring", "expired", "unverified"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TlsResult:
    """Result of inspecting a server's TLS endpoint and certificate."""

    target: str
    host: str
    port: int = 443
    resolved_ip: Optional[str] = None
    ip_version: Optional[int] = None
    verified: bool = False
    verify_error: Optional[str] = None
    tls_version: Optional[str] = None
    cipher_name: Optional[str] = None
    cipher_bits: Optional[int] = None
    alpn: Optional[str] = None
    timing: TlsTiming = field(default_factory=TlsTiming)
    cert: Optional[TlsCertInfo] = None
    supported_protocols: dict[str, bool] = field(default_factory=dict)
    pem: Optional[str] = None
    geo: Optional[IPResult] = None
    error: Optional[str] = None

    def is_ok(self, strict: bool = False) -> bool:
        if self.error is not None or not self.verified:
            return False
        if self.cert is not None:
            if self.cert.status == "expired":
                return False
            if strict and self.cert.status == "expiring":
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "host": self.host,
            "port": self.port,
            "resolved_ip": self.resolved_ip,
            "ip_version": self.ip_version,
            "verified": self.verified,
            "verify_error": self.verify_error,
            "tls_version": self.tls_version,
            "cipher_name": self.cipher_name,
            "cipher_bits": self.cipher_bits,
            "alpn": self.alpn,
            "timing": self.timing.to_dict(),
            "cert": self.cert.to_dict() if self.cert is not None else None,
            "supported_protocols": dict(self.supported_protocols),
            "geo": self.geo.to_dict() if self.geo is not None else None,
            "error": self.error,
        }

    def to_csv_row(self) -> dict[str, Any]:
        cert = self.cert
        timing = self.timing
        return {
            "target": self.target,
            "host": self.host,
            "port": self.port,
            "resolved_ip": self.resolved_ip or "",
            "verified": self.verified,
            "verify_error": self.verify_error or "",
            "tls_version": self.tls_version or "",
            "cipher_name": self.cipher_name or "",
            "cipher_bits": "" if self.cipher_bits is None else self.cipher_bits,
            "alpn": self.alpn or "",
            "dns_ms": f"{timing.dns_ms:.2f}" if timing.dns_ms is not None else "",
            "tcp_ms": f"{timing.tcp_ms:.2f}" if timing.tcp_ms is not None else "",
            "tls_ms": f"{timing.tls_ms:.2f}" if timing.tls_ms is not None else "",
            "total_ms": f"{timing.total_ms:.2f}" if timing.total_ms is not None else "",
            "cert_status": cert.status if cert else "",
            "subject_cn": cert.subject_cn or "" if cert else "",
            "issuer_cn": cert.issuer_cn or "" if cert else "",
            "not_before": cert.not_before or "" if cert else "",
            "not_after": cert.not_after or "" if cert else "",
            "days_remaining": "" if (cert is None or cert.days_remaining is None) else cert.days_remaining,
            "self_signed": "" if (cert is None or cert.self_signed is None) else cert.self_signed,
            "hostname_matched": "" if (cert is None or cert.hostname_matched is None) else cert.hostname_matched,
            "sha256_fingerprint": cert.sha256_fingerprint or "" if cert else "",
            "sans": ";".join(cert.sans) if cert else "",
            "error": self.error or "",
        }
