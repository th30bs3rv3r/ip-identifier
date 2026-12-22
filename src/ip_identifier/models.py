"""Data models and offline IP classification helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import ipaddress
from typing import Any, Optional, Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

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
        return {field: "" if data.get(field) is None else data[field] for field in CSV_FIELDS}


def classify_ip(ip_obj: IPAddress) -> str:
    """Return a human-readable scope classification for an IP address."""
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
