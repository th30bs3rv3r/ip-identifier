"""Cross-platform parallel multi-target ping engine (ICMP + TCP fallback)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import math
import time
from typing import Callable, Optional, Sequence

from .models import IPResult, PingSample, PingTargetResult
from .providers import ProviderError, enrich_ips, resolve_target
from .tracer import ProbeBackend, check_tcp_reachability, compute_jitter, select_backend

DEFAULT_PING_COUNT = 4
DEFAULT_PING_INTERVAL = 0.5
DEFAULT_PING_TIMEOUT = 1.5
DEFAULT_PING_TTL = 128
DEFAULT_TCP_PING_PORT = 443


def percentile(values: Sequence[float], pct: float) -> Optional[float]:
    """Compute a linear-interpolated percentile (0..100) for `values`."""
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return float(ordered[low])
    weight = rank - low
    return ordered[low] + (ordered[high] - ordered[low]) * weight


def build_ping_result(
    target: str,
    resolved_ip: Optional[str],
    ip_version: Optional[int],
    method: str,
    samples: Sequence[PingSample],
    geo: Optional[IPResult] = None,
    error: Optional[str] = None,
) -> PingTargetResult:
    """Aggregate ping samples into summary statistics and percentiles."""
    sent = len(samples)
    replies = [s for s in samples if s.status == "reply" and s.rtt_ms is not None]
    received = len(replies)
    loss_pct = 100.0 if sent == 0 else ((sent - received) / sent) * 100.0
    rtts = [s.rtt_ms for s in replies if s.rtt_ms is not None]

    return PingTargetResult(
        target=target,
        resolved_ip=resolved_ip,
        ip_version=ip_version,
        method=method,
        sent=sent,
        received=received,
        loss_pct=loss_pct,
        min_ms=min(rtts) if rtts else None,
        avg_ms=(sum(rtts) / len(rtts)) if rtts else None,
        max_ms=max(rtts) if rtts else None,
        jitter_ms=compute_jitter(rtts),
        p50_ms=percentile(rtts, 50.0),
        p95_ms=percentile(rtts, 95.0),
        p99_ms=percentile(rtts, 99.0),
        geo=geo,
        error=error,
        samples=list(samples),
    )


def _single_probe(
    dest_ip: str,
    seq: int,
    timeout: float,
    backend: Optional[ProbeBackend],
    tcp_port: Optional[int],
) -> PingSample:
    if tcp_port is not None:
        check = check_tcp_reachability(dest_ip, dest_ip, port=tcp_port, timeout=timeout)
        if check.reachable and check.rtt_ms is not None:
            return PingSample(seq=seq, rtt_ms=check.rtt_ms, status="reply")
        return PingSample(seq=seq, status="timeout")

    assert backend is not None
    timeout_ms = max(100, int(timeout * 1000))
    probe = backend.probe(dest_ip, ttl=DEFAULT_PING_TTL, seq=seq, timeout_ms=timeout_ms)
    if probe.status in ("destination", "reply") and probe.rtt_ms is not None:
        return PingSample(seq=seq, rtt_ms=probe.rtt_ms, status="reply")
    if probe.status == "unreachable":
        return PingSample(seq=seq, status="unreachable")
    return PingSample(seq=seq, status="timeout")


def ping_target(
    raw_target: str,
    count: int = DEFAULT_PING_COUNT,
    interval: float = DEFAULT_PING_INTERVAL,
    timeout: float = DEFAULT_PING_TIMEOUT,
    family: Optional[int] = None,
    tcp_port: Optional[int] = None,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    backend: Optional[ProbeBackend] = None,
    backend_selector: Callable[[int], Optional[ProbeBackend]] = select_backend,
    geo_enricher: Callable[..., dict[str, IPResult]] = enrich_ips,
) -> PingTargetResult:
    """Ping a single target `count` times using native ICMP or TCP fallback."""
    cleaned = raw_target.strip()
    try:
        dest_ip, hostname, ip_obj = resolve_target(cleaned, family=family)
    except ProviderError as exc:
        return PingTargetResult(target=cleaned, error=str(exc))

    if not dest_ip or ip_obj is None:
        return PingTargetResult(target=cleaned, error="Please provide a valid IP address, domain, or URL.")

    display_target = hostname or dest_ip
    ip_version = ip_obj.version

    owns_backend = False
    active_backend = backend
    active_tcp_port = tcp_port

    if active_tcp_port is not None:
        method = f"tcp/{active_tcp_port}"
    else:
        if active_backend is None:
            active_backend = backend_selector(ip_version)
            owns_backend = active_backend is not None
        if active_backend is not None:
            method = active_backend.name
        else:
            active_tcp_port = DEFAULT_TCP_PING_PORT
            method = f"tcp/{active_tcp_port} (fallback)"

    samples: list[PingSample] = []
    try:
        for seq in range(1, count + 1):
            samples.append(_single_probe(dest_ip, seq, timeout, active_backend, active_tcp_port))
            if seq < count and interval > 0:
                time.sleep(interval)
    finally:
        if owns_backend and active_backend is not None:
            active_backend.close()

    geo: Optional[IPResult] = None
    if do_geo:
        geo = geo_enricher([dest_ip], provider=provider, timeout=geo_timeout).get(dest_ip)

    return build_ping_result(
        target=display_target,
        resolved_ip=dest_ip,
        ip_version=ip_version,
        method=method,
        samples=samples,
        geo=geo,
    )


def ping_targets(
    targets: Sequence[str],
    count: int = DEFAULT_PING_COUNT,
    interval: float = DEFAULT_PING_INTERVAL,
    timeout: float = DEFAULT_PING_TIMEOUT,
    family: Optional[int] = None,
    tcp_port: Optional[int] = None,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    backend_selector: Callable[[int], Optional[ProbeBackend]] = select_backend,
    geo_enricher: Callable[..., dict[str, IPResult]] = enrich_ips,
) -> list[PingTargetResult]:
    """Ping multiple targets concurrently and batch-enrich GeoIP metadata."""
    cleaned = [t.strip() for t in targets if t.strip()]
    if not cleaned:
        return []

    def _run_one(target: str) -> PingTargetResult:
        return ping_target(
            target,
            count=count,
            interval=interval,
            timeout=timeout,
            family=family,
            tcp_port=tcp_port,
            do_geo=False,
            provider=provider,
            geo_timeout=geo_timeout,
            backend_selector=backend_selector,
            geo_enricher=geo_enricher,
        )

    if len(cleaned) == 1:
        results = [_run_one(cleaned[0])]
    else:
        workers = min(8, len(cleaned))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            results = list(executor.map(_run_one, cleaned))

    if do_geo:
        ips = [r.resolved_ip for r in results if r.resolved_ip]
        geo_map = geo_enricher(ips, provider=provider, timeout=geo_timeout)
        for res in results:
            if res.resolved_ip:
                res.geo = geo_map.get(res.resolved_ip)

    return results


def watch_ping(
    targets: Sequence[str],
    on_round: Optional[Callable[[list[PingTargetResult], int], None]] = None,
    count: Optional[int] = None,
    interval: float = 1.0,
    timeout: float = DEFAULT_PING_TIMEOUT,
    family: Optional[int] = None,
    tcp_port: Optional[int] = None,
    do_geo: bool = True,
    provider: str = "auto",
    geo_timeout: float = 10.0,
    backend_selector: Callable[[int], Optional[ProbeBackend]] = select_backend,
    geo_enricher: Callable[..., dict[str, IPResult]] = enrich_ips,
) -> list[PingTargetResult]:
    """Continuously ping one or more targets, accumulating rolling statistics."""
    cleaned = [t.strip() for t in targets if t.strip()]
    if not cleaned:
        return []

    # Resolve all targets upfront.
    resolved: list[tuple[str, Optional[str], Optional[int], Optional[str]]] = []
    for raw in cleaned:
        try:
            dest_ip, hostname, ip_obj = resolve_target(raw, family=family)
            if not dest_ip or ip_obj is None:
                resolved.append((raw, None, None, "Invalid target"))
            else:
                resolved.append((hostname or dest_ip, dest_ip, ip_obj.version, None))
        except ProviderError as exc:
            resolved.append((raw, None, None, str(exc)))

    geo_map: dict[str, IPResult] = {}
    if do_geo:
        ips = [ip for _, ip, _, err in resolved if ip and err is None]
        if ips:
            geo_map = geo_enricher(ips, provider=provider, timeout=geo_timeout)

    backends: dict[int, Optional[ProbeBackend]] = {}
    if tcp_port is None:
        needed_versions = {ver for _, ip, ver, err in resolved if ip and ver and err is None}
        for ver in needed_versions:
            backends[ver] = backend_selector(ver)

    samples_by_idx: dict[int, list[PingSample]] = {i: [] for i in range(len(resolved))}
    last_results: list[PingTargetResult] = []

    try:
        round_idx = 0
        while count is None or round_idx < count:
            round_idx += 1

            def _probe_idx(idx: int) -> tuple[int, Optional[PingSample]]:
                _disp, ip, ver, err = resolved[idx]
                if not ip or err is not None or ver is None:
                    return idx, None
                if tcp_port is not None:
                    return idx, _single_probe(ip, round_idx, timeout, None, tcp_port)
                b = backends.get(ver)
                if b is not None:
                    return idx, _single_probe(ip, round_idx, timeout, b, None)
                return idx, _single_probe(ip, round_idx, timeout, None, DEFAULT_TCP_PING_PORT)

            if len(resolved) == 1:
                probe_outcomes = [_probe_idx(0)]
            else:
                with ThreadPoolExecutor(max_workers=min(8, len(resolved))) as executor:
                    probe_outcomes = list(executor.map(_probe_idx, range(len(resolved))))

            for idx, sample in probe_outcomes:
                if sample is not None:
                    samples_by_idx[idx].append(sample)

            round_results: list[PingTargetResult] = []
            for idx, (disp, ip, ver, err) in enumerate(resolved):
                if err is not None or not ip or ver is None:
                    round_results.append(PingTargetResult(target=disp, error=err))
                    continue
                if tcp_port is not None:
                    method = f"tcp/{tcp_port}"
                elif backends.get(ver) is not None:
                    method = backends[ver].name  # type: ignore[union-attr]
                else:
                    method = f"tcp/{DEFAULT_TCP_PING_PORT} (fallback)"
                round_results.append(
                    build_ping_result(
                        target=disp,
                        resolved_ip=ip,
                        ip_version=ver,
                        method=method,
                        samples=samples_by_idx[idx],
                        geo=geo_map.get(ip),
                    )
                )

            last_results = round_results
            if on_round is not None:
                on_round(round_results, round_idx)

            if count is not None and round_idx >= count:
                break
            if interval > 0:
                time.sleep(interval)
    except KeyboardInterrupt:
        pass
    finally:
        for b in backends.values():
            if b is not None:
                b.close()

    return last_results
