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
