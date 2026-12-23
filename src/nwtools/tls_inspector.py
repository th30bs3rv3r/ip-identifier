"""Zero-dependency TLS & X.509 certificate inspector using Python stdlib."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import ipaddress
import socket
import ssl
import time
from typing import Any, Callable, Optional, Sequence
from urllib.parse import urlparse
import warnings

from .models import IPResult, TlsCertInfo, TlsResult, TlsTiming
from .providers import ProviderError, enrich_ips, resolve_target

DEFAULT_TLS_PORT = 443
DEFAULT_TLS_TIMEOUT = 5.0
DEFAULT_WARN_DAYS = 30

_PROTOCOL_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("TLSv1.0", "TLSv1"),
    ("TLSv1.1", "TLSv1_1"),
    ("TLSv1.2", "TLSv1_2"),
    ("TLSv1.3", "TLSv1_3"),
)


def parse_tls_target(raw_target: str, default_port: int = DEFAULT_TLS_PORT) -> tuple[str, int]:
    """Parse hostname/IP and port from host, host:port, [ipv6]:port, or URL."""
    cleaned = raw_target.strip()
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = parsed.hostname or cleaned
        port = parsed.port if parsed.port is not None else default_port
        return host, port

    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket != -1:
            host = cleaned[1:end_bracket]
            rest = cleaned[end_bracket + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port

    # IPv6 literal without brackets has multiple colons.
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)

    return cleaned, default_port


def _extract_rdn_field(rdn_tuple: Sequence[Any], field_name: str) -> Optional[str]:
    for rdn in rdn_tuple:
        for pair in rdn:
            if len(pair) == 2 and pair[0] == field_name:
                return str(pair[1])
    return None


def _format_sha256(der_bytes: bytes) -> str:
    digest = hashlib.sha256(der_bytes).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def match_hostname_pattern(pattern: str, hostname: str) -> bool:
    """Match a hostname against an X.509 DNS SAN pattern (supports single-label wildcard)."""
    pat = pattern.lower().rstrip(".")
    host = hostname.lower().rstrip(".")
    if not pat or not host:
        return False
    if pat == host:
        return True
    if pat.startswith("*."):
        suffix = pat[2:]
        if "." not in suffix or "." not in host:
            return False
        if not host.endswith("." + suffix):
            return False
        # Wildcard matches strictly one left-most label.
        prefix = host[: -(len(suffix) + 1)]
        return bool(prefix) and "." not in prefix
    return False


def _check_san_match(hostname: str, sans: Sequence[str], subject_cn: Optional[str]) -> bool:
    # Literal IP match
    try:
        target_ip = ipaddress.ip_address(hostname)
        for san in sans:
            try:
                if ipaddress.ip_address(san) == target_ip:
                    return True
            except ValueError:
                continue
        return False
    except ValueError:
        pass

    if sans:
        return any(match_hostname_pattern(san, hostname) for san in sans)
    if subject_cn:
        return match_hostname_pattern(subject_cn, hostname)
    return False


def _parse_cert_dict(
    cert_dict: dict[str, Any],
    der_bytes: Optional[bytes],
    hostname: str,
    warn_days: int,
    now: Optional[datetime] = None,
) -> TlsCertInfo:
    current = now or datetime.now(timezone.utc)
    subject = cert_dict.get("subject") or ()
    issuer = cert_dict.get("issuer") or ()
    subject_cn = _extract_rdn_field(subject, "commonName")
    subject_org = _extract_rdn_field(subject, "organizationName")
    issuer_cn = _extract_rdn_field(issuer, "commonName")
    issuer_org = _extract_rdn_field(issuer, "organizationName")

    raw_not_before = cert_dict.get("notBefore")
    raw_not_after = cert_dict.get("notAfter")
    not_before_iso: Optional[str] = None
    not_after_iso: Optional[str] = None
    days_remaining: Optional[int] = None

    if raw_not_before:
        nb_dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(raw_not_before), tz=timezone.utc)
        not_before_iso = nb_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if raw_not_after:
        na_dt = datetime.fromtimestamp(ssl.cert_time_to_seconds(raw_not_after), tz=timezone.utc)
        not_after_iso = na_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        days_remaining = int((na_dt - current).total_seconds() // 86400)

    sans = [str(val) for kind, val in (cert_dict.get("subjectAltName") or ()) if kind in ("DNS", "IP Address")]
    self_signed = bool(subject) and subject == issuer
    hostname_matched = _check_san_match(hostname, sans, subject_cn)

    if days_remaining is not None and days_remaining < 0:
        status = "expired"
    elif days_remaining is not None and days_remaining <= warn_days:
        status = "expiring"
    else:
        status = "valid"

    return TlsCertInfo(
        subject_cn=subject_cn,
        subject_org=subject_org,
        issuer_cn=issuer_cn,
        issuer_org=issuer_org,
        not_before=not_before_iso,
        not_after=not_after_iso,
        days_remaining=days_remaining,
        serial_number=str(cert_dict.get("serialNumber")) if cert_dict.get("serialNumber") else None,
        version=int(cert_dict.get("version")) if cert_dict.get("version") is not None else None,
        sha256_fingerprint=_format_sha256(der_bytes) if der_bytes else None,
        sans=sans,
        hostname_matched=hostname_matched,
        self_signed=self_signed,
        status=status,
    )


def _create_verified_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:
        pass
    return ctx


def _create_unverified_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except NotImplementedError:
        pass
    return ctx


def probe_supported_protocols(
    host: str,
    dest_ip: str,
    port: int,
    timeout: float = 3.0,
) -> dict[str, bool]:
    """Probe which TLS protocol versions (1.0 - 1.3) the server accepts."""
    supported: dict[str, bool] = {}
    for label, attr in _PROTOCOL_CANDIDATES:
        tls_ver = getattr(ssl.TLSVersion, attr, None)
        if tls_ver is None:
            supported[label] = False
            continue
        try:
            ctx = _create_unverified_context()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = tls_ver
                ctx.maximum_version = tls_ver
            if attr in ("TLSv1", "TLSv1_1"):
                try:
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
            with socket.create_connection((dest_ip, port), timeout=timeout) as raw_sock:
                raw_sock.settimeout(timeout)
                with ctx.wrap_socket(raw_sock, server_hostname=host):
                    supported[label] = True
        except (OSError, ssl.SSLError, ValueError):
            supported[label] = False
    return supported


def inspect_tls(
    raw_target: str,
    port: Optional[int] = None,
    timeout: float = DEFAULT_TLS_TIMEOUT,
    family: Optional[int] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    check_protocols: bool = False,
    include_pem: bool = False,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    geo_enricher: Callable[..., dict[str, IPResult]] = enrich_ips,
) -> TlsResult:
    """Connect to a TLS endpoint, verify its certificate, and collect telemetry."""
    host, parsed_port = parse_tls_target(raw_target, default_port=DEFAULT_TLS_PORT)
    active_port = port if port is not None else parsed_port

    t0 = time.perf_counter()
    try:
        dest_ip, _hostname, ip_obj = resolve_target(host, family=family)
    except ProviderError as exc:
        return TlsResult(target=raw_target, host=host, port=active_port, error=str(exc))

    if not dest_ip or ip_obj is None:
        return TlsResult(target=raw_target, host=host, port=active_port, error="Invalid TLS target.")

    dns_ms = (time.perf_counter() - t0) * 1000.0
    result = TlsResult(
        target=raw_target,
        host=host,
        port=active_port,
        resolved_ip=dest_ip,
        ip_version=ip_obj.version,
        timing=TlsTiming(dns_ms=dns_ms),
    )

    try:
        t_tcp = time.perf_counter()
        with socket.create_connection((dest_ip, active_port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            tcp_ms = (time.perf_counter() - t_tcp) * 1000.0
            result.timing.tcp_ms = tcp_ms

            t_tls = time.perf_counter()
            ctx = _create_verified_context()
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                tls_ms = (time.perf_counter() - t_tls) * 1000.0
                result.timing.tls_ms = tls_ms
                result.timing.total_ms = dns_ms + tcp_ms + tls_ms
                result.verified = True
                result.tls_version = tls_sock.version()
                cipher = tls_sock.cipher()
                if cipher:
                    result.cipher_name = cipher[0]
                    result.cipher_bits = cipher[2]
                result.alpn = tls_sock.selected_alpn_protocol()
                der_bytes = tls_sock.getpeercert(binary_form=True)
                cert_dict = tls_sock.getpeercert() or {}
                result.cert = _parse_cert_dict(cert_dict, der_bytes, host, warn_days=warn_days)
                if include_pem and der_bytes:
                    result.pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    except ssl.SSLCertVerificationError as exc:
        result.verified = False
        result.verify_error = getattr(exc, "verify_message", None) or str(exc)
        # Fallback unverified handshake to capture negotiated TLS details & DER fingerprint.
        try:
            with socket.create_connection((dest_ip, active_port), timeout=timeout) as raw_sock:
                raw_sock.settimeout(timeout)
                t_tls = time.perf_counter()
                ctx = _create_unverified_context()
                with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                    tls_ms = (time.perf_counter() - t_tls) * 1000.0
                    result.timing.tls_ms = tls_ms
                    result.timing.total_ms = (result.timing.dns_ms or 0.0) + (result.timing.tcp_ms or 0.0) + tls_ms
                    result.tls_version = tls_sock.version()
                    cipher = tls_sock.cipher()
                    if cipher:
                        result.cipher_name = cipher[0]
                        result.cipher_bits = cipher[2]
                    result.alpn = tls_sock.selected_alpn_protocol()
                    der_bytes = tls_sock.getpeercert(binary_form=True)
                    result.cert = TlsCertInfo(
                        sha256_fingerprint=_format_sha256(der_bytes) if der_bytes else None,
                        status="expired" if "expired" in (result.verify_error or "").lower() else "unverified",
                    )
                    if include_pem and der_bytes:
                        result.pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        except (OSError, ssl.SSLError):
            pass
    except (OSError, ssl.SSLError) as exc:
        result.error = str(exc)

    if check_protocols and result.error is None:
        result.supported_protocols = probe_supported_protocols(host, dest_ip, active_port, timeout=min(3.0, timeout))

    if do_geo and result.error is None:
        result.geo = geo_enricher([dest_ip], provider=provider, timeout=geo_timeout).get(dest_ip)

    return result


def inspect_tls_targets(
    targets: Sequence[str],
    port: Optional[int] = None,
    timeout: float = DEFAULT_TLS_TIMEOUT,
    family: Optional[int] = None,
    warn_days: int = DEFAULT_WARN_DAYS,
    check_protocols: bool = False,
    include_pem: bool = False,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    geo_enricher: Callable[..., dict[str, IPResult]] = enrich_ips,
) -> list[TlsResult]:
    """Inspect multiple TLS targets concurrently and batch-enrich GeoIP info."""
    cleaned = [t.strip() for t in targets if t.strip()]
    if not cleaned:
        return []

    def _one(target: str) -> TlsResult:
        return inspect_tls(
            target,
            port=port,
            timeout=timeout,
            family=family,
            warn_days=warn_days,
            check_protocols=check_protocols,
            include_pem=include_pem,
            do_geo=False,
            provider=provider,
            geo_timeout=geo_timeout,
            geo_enricher=geo_enricher,
        )

    if len(cleaned) == 1:
        results = [_one(cleaned[0])]
    else:
        with ThreadPoolExecutor(max_workers=min(8, len(cleaned))) as executor:
            results = list(executor.map(_one, cleaned))

    if do_geo:
        ips = [r.resolved_ip for r in results if r.resolved_ip and r.error is None]
        geo_map = geo_enricher(ips, provider=provider, timeout=geo_timeout)
        for res in results:
            if res.resolved_ip:
                res.geo = geo_map.get(res.resolved_ip)

    return results
