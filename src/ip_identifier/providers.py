"""Target validation, URL parsing, DNS/rDNS resolution, and GeoIP providers."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import socket
from typing import Any, Callable, Optional, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from . import __version__
from .models import (
    IPAddress,
    IPResult,
    build_local_result,
    classify_ip,
    format_utc_offset,
    is_public_ip,
)

IP_API_FIELDS = ",".join(
    (
        "status",
        "message",
        "continent",
        "continentCode",
        "country",
        "countryCode",
        "region",
        "regionName",
        "city",
        "district",
        "zip",
        "lat",
        "lon",
        "timezone",
        "offset",
        "currency",
        "isp",
        "org",
        "as",
        "asname",
        "reverse",
        "mobile",
        "proxy",
        "hosting",
        "query",
    )
)

IP_API_BATCH_LIMIT = 100
DEFAULT_TIMEOUT = 10.0
USER_AGENT = f"ip-identifier/{__version__}"
VALID_PROVIDERS = ("auto", "ip-api", "ipwho")

Fetcher = Callable[[str, float], dict[str, Any]]
BatchFetcher = Callable[[str, list[dict[str, str]], float], list[dict[str, Any]]]


class ProviderError(Exception):
    """Raised when an IP lookup or target resolution fails."""


def _clean_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text if text else None


def _clean_float(value: Any) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _clean_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    return None


def _fetch_json(url: str, timeout: float) -> dict[str, Any]:
    request = Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        raise ProviderError(f"HTTP {exc.code}: {exc.reason}") from exc
    except URLError as exc:
        raise ProviderError(f"Network error: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ProviderError(f"Request timed out after {timeout}s") from exc
    except OSError as exc:
        raise ProviderError(f"Connection failed: {exc}") from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError("Provider returned invalid JSON") from exc

    if not isinstance(payload, dict):
        raise ProviderError("Provider returned an unexpected response format")
    return payload


def _post_json(url: str, body: list[dict[str, str]], timeout: float) -> list[dict[str, Any]]:
    encoded_body = json.dumps(body).encode("utf-8")
    request = Request(
        url,
        data=encoded_body,
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        raise ProviderError(f"HTTP {exc.code}: {exc.reason}") from exc
    except URLError as exc:
        raise ProviderError(f"Network error: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ProviderError(f"Request timed out after {timeout}s") from exc
    except OSError as exc:
        raise ProviderError(f"Connection failed: {exc}") from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError("Provider returned invalid JSON") from exc

    if not isinstance(payload, list):
        raise ProviderError("Provider returned an unexpected batch response format")
    return payload


def extract_target_host(raw_target: str) -> str:
    """Extract a bare hostname or IP literal from input that may be a URL."""
    cleaned = raw_target.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        if parsed.hostname:
            return parsed.hostname
    if cleaned.startswith("[") and cleaned.endswith("]"):
        return cleaned[1:-1]
    return cleaned


def resolve_target(
    raw_target: str,
    family: Optional[int] = None,
) -> tuple[str, Optional[str], Optional[IPAddress]]:
    """Normalize a target into (query_ip, hostname, ip_obj).

    Empty string, 'me', or 'self' map to ('', None, None) for self-lookup.
    Full URLs are stripped down to their hostname. Literal IPv4/IPv6 strings
    are parsed directly; hostnames are resolved via DNS respecting `family`.
    """
    cleaned = raw_target.strip()
    if not cleaned or cleaned.lower() in {"me", "self"}:
        return "", None, None

    candidate = extract_target_host(cleaned)

    try:
        ip_obj = ipaddress.ip_address(candidate)
        if family == socket.AF_INET and ip_obj.version != 4:
            raise ProviderError(f"Target '{candidate}' is IPv6, but -4 (IPv4) was requested")
        if family == socket.AF_INET6 and ip_obj.version != 6:
            raise ProviderError(f"Target '{candidate}' is IPv4, but -6 (IPv6) was requested")
        return str(ip_obj), None, ip_obj
    except ValueError:
        pass

    addr_family = family if family in (socket.AF_INET, socket.AF_INET6) else socket.AF_UNSPEC
    try:
        infos = socket.getaddrinfo(candidate, None, family=addr_family, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProviderError(f"Could not resolve '{candidate}': {exc}") from exc

    if not infos:
        raise ProviderError(f"No IP address found for '{candidate}'")

    if family in (socket.AF_INET, socket.AF_INET6):
        chosen = infos[0][4][0]
    else:
        # Prefer IPv4 when both families exist, otherwise take the first address.
        ipv4 = [info[4][0] for info in infos if info[0] == socket.AF_INET]
        chosen = ipv4[0] if ipv4 else infos[0][4][0]

    ip_obj = ipaddress.ip_address(chosen)
    return str(ip_obj), candidate, ip_obj


def _parse_ip_obj(value: Optional[str]) -> Optional[IPAddress]:
    if not value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _parse_ip_api_item(
    target: str,
    query_ip: str,
    hostname: Optional[str],
    data: dict[str, Any],
) -> IPResult:
    if data.get("status") != "success":
        message = _clean_str(data.get("message")) or "lookup failed"
        raise ProviderError(f"ip-api: {message}")

    returned_ip = _clean_str(data.get("query")) or (query_ip or None)
    ip_obj = _parse_ip_obj(returned_ip)

    return IPResult(
        target=target,
        status="success",
        provider="ip-api",
        query=returned_ip,
        ip_version=ip_obj.version if ip_obj else None,
        ip_scope=classify_ip(ip_obj) if ip_obj else None,
        hostname=hostname,
        continent=_clean_str(data.get("continent")),
        continent_code=_clean_str(data.get("continentCode")),
        country=_clean_str(data.get("country")),
        country_code=_clean_str(data.get("countryCode")),
        region=_clean_str(data.get("region")),
        region_name=_clean_str(data.get("regionName")),
        city=_clean_str(data.get("city")),
        district=_clean_str(data.get("district")),
        zip_code=_clean_str(data.get("zip")),
        latitude=_clean_float(data.get("lat")),
        longitude=_clean_float(data.get("lon")),
        timezone=_clean_str(data.get("timezone")),
        utc_offset=format_utc_offset(data.get("offset")),
        currency=_clean_str(data.get("currency")),
        isp=_clean_str(data.get("isp")),
        org=_clean_str(data.get("org")),
        asn=_clean_str(data.get("as")),
        as_name=_clean_str(data.get("asname")),
        reverse_dns=_clean_str(data.get("reverse")),
        mobile=_clean_bool(data.get("mobile")),
        proxy=_clean_bool(data.get("proxy")),
        hosting=_clean_bool(data.get("hosting")),
    )


def lookup_ip_api(
    target: str,
    query_ip: str,
    hostname: Optional[str],
    timeout: float,
    fetcher: Fetcher = _fetch_json,
) -> IPResult:
    """Query http://ip-api.com (free tier supports HTTP only)."""
    encoded = quote(query_ip, safe=":")
    url = f"http://ip-api.com/json/{encoded}?fields={IP_API_FIELDS}"
    data = fetcher(url, timeout)
    return _parse_ip_api_item(target, query_ip, hostname, data)


def lookup_batch_ip_api(
    ips: Sequence[str],
    timeout: float = DEFAULT_TIMEOUT,
    batch_fetcher: BatchFetcher = _post_json,
) -> dict[str, IPResult]:
    """Query http://ip-api.com/batch in chunks of 100 unique IPs."""
    unique_ips = list(dict.fromkeys(ip for ip in ips if is_public_ip(ip)))
    results: dict[str, IPResult] = {}
    url = f"http://ip-api.com/batch?fields={IP_API_FIELDS}"

    for start in range(0, len(unique_ips), IP_API_BATCH_LIMIT):
        chunk = unique_ips[start : start + IP_API_BATCH_LIMIT]
        body = [{"query": ip} for ip in chunk]
        items = batch_fetcher(url, body, timeout)
        for ip, item in zip(chunk, items):
            if not isinstance(item, dict):
                continue
            try:
                parsed = _parse_ip_api_item(ip, ip, None, item)
                results[ip] = parsed
            except ProviderError:
                continue
    return results


def lookup_ipwho(
    target: str,
    query_ip: str,
    hostname: Optional[str],
    timeout: float,
    fetcher: Fetcher = _fetch_json,
) -> IPResult:
    """Query https://ipwho.is (free HTTPS endpoint, no API key required)."""
    encoded = quote(query_ip, safe=":")
    url = f"https://ipwho.is/{encoded}" if encoded else "https://ipwho.is/"
    data = fetcher(url, timeout)

    if data.get("success") is not True:
        message = _clean_str(data.get("message")) or "lookup failed"
        raise ProviderError(f"ipwho: {message}")

    returned_ip = _clean_str(data.get("ip")) or (query_ip or None)
    ip_obj = _parse_ip_obj(returned_ip)
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    timezone_info = data.get("timezone") if isinstance(data.get("timezone"), dict) else {}
    currency_info = data.get("currency") if isinstance(data.get("currency"), dict) else {}

    raw_asn = connection.get("asn")
    asn = f"AS{raw_asn}" if raw_asn not in (None, "") else None
    utc_offset = _clean_str(timezone_info.get("utc"))
    if utc_offset and not utc_offset.upper().startswith("UTC"):
        utc_offset = f"UTC{utc_offset}"

    return IPResult(
        target=target,
        status="success",
        provider="ipwho",
        query=returned_ip,
        ip_version=ip_obj.version if ip_obj else None,
        ip_scope=classify_ip(ip_obj) if ip_obj else None,
        hostname=hostname,
        continent=_clean_str(data.get("continent")),
        continent_code=_clean_str(data.get("continent_code")),
        country=_clean_str(data.get("country")),
        country_code=_clean_str(data.get("country_code")),
        region=_clean_str(data.get("region_code")),
        region_name=_clean_str(data.get("region")),
        city=_clean_str(data.get("city")),
        zip_code=_clean_str(data.get("postal")),
        latitude=_clean_float(data.get("latitude")),
        longitude=_clean_float(data.get("longitude")),
        timezone=_clean_str(timezone_info.get("id")),
        utc_offset=utc_offset,
        currency=_clean_str(currency_info.get("code")),
        isp=_clean_str(connection.get("isp")),
        org=_clean_str(connection.get("org")),
        asn=asn,
        as_name=_clean_str(connection.get("domain")),
    )


def enrich_ips(
    ips: Sequence[str],
    provider: str = "auto",
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Fetcher = _fetch_json,
    batch_fetcher: BatchFetcher = _post_json,
) -> dict[str, IPResult]:
    """Enrich multiple public IPs with GeoIP/ASN data using batch API + fallback."""
    public_ips = list(dict.fromkeys(ip for ip in ips if is_public_ip(ip)))
    if not public_ips:
        return {}

    results: dict[str, IPResult] = {}

    if provider in ("auto", "ip-api"):
        try:
            results.update(
                lookup_batch_ip_api(public_ips, timeout=timeout, batch_fetcher=batch_fetcher)
            )
        except ProviderError:
            if provider == "ip-api":
                return results

    remaining = [ip for ip in public_ips if ip not in results]
    if remaining and provider in ("auto", "ipwho"):
        def _fetch_one(ip: str) -> tuple[str, Optional[IPResult]]:
            try:
                return ip, lookup_ipwho(ip, ip, None, timeout=timeout, fetcher=fetcher)
            except ProviderError:
                return ip, None

        workers = min(4, len(remaining))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            for ip, res in executor.map(_fetch_one, remaining):
                if res is not None:
                    results[ip] = res

    return results


def reverse_dns_lookup(ip: str) -> Optional[str]:
    """Perform a single reverse DNS (PTR) lookup, returning None on failure."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host or None
    except (OSError, socket.herror, socket.gaierror):
        return None


def resolve_reverse_dns_batch(
    ips: Sequence[str],
    max_workers: int = 8,
) -> dict[str, Optional[str]]:
    """Resolve PTR hostnames concurrently for a list of IP addresses."""
    unique_ips = list(dict.fromkeys(ip for ip in ips if ip))
    if not unique_ips:
        return {}
    workers = min(max_workers, len(unique_ips))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        hostnames = list(executor.map(reverse_dns_lookup, unique_ips))
    return dict(zip(unique_ips, hostnames))


def lookup_target(
    raw_target: str,
    provider: str = "auto",
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Fetcher = _fetch_json,
) -> IPResult:
    """Resolve and look up a single IP, hostname, URL, or self target."""
    if provider not in VALID_PROVIDERS:
        raise ValueError(f"Unknown provider: {provider!r}")

    display_target = raw_target.strip() or "me"
    try:
        query_ip, hostname, ip_obj = resolve_target(raw_target)
    except ProviderError as exc:
        return IPResult(target=display_target, status="error", error=str(exc))

    if ip_obj is not None and not ip_obj.is_global:
        return build_local_result(display_target, ip_obj, hostname=hostname)

    if provider == "ip-api":
        chain = (lookup_ip_api,)
    elif provider == "ipwho":
        chain = (lookup_ipwho,)
    else:
        chain = (lookup_ip_api, lookup_ipwho)

    errors: list[str] = []
    for func in chain:
        try:
            return func(display_target, query_ip, hostname, timeout, fetcher=fetcher)
        except ProviderError as exc:
            errors.append(str(exc))

    return IPResult(
        target=display_target,
        status="error",
        provider=provider,
        query=query_ip or None,
        hostname=hostname,
        error="; ".join(errors),
    )
