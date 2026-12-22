"""Output formatting (ASCII banner, ANSI colors, tables, trace reports, JSON, CSV)."""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .models import CSV_FIELDS, TRACE_CSV_FIELDS, HopResult, IPResult, TraceResult

BANNER = r"""
 ___ ____     ___ ____  _____ _   _ _____ ___ _____ ___ _____ ____
|_ _|  _ \   |_ _|  _ \| ____| \ | |_   _|_ _|  ___|_ _| ____|  _ \
 | || |_) |   | || | | |  _| |  \| | | |  | || |_   | ||  _| | |_) |
 | ||  __/    | || |_| | |___| |\  | | |  | ||  _|  | || |___|  _ <
|___|_|      |___|____/|_____|_| \_| |_| |___|_|   |___|_____|_| \_\
""".strip("\n")

SEPARATOR = "=" * 68
TRACE_SEPARATOR = "=" * 108


class Palette:
    """Minimal ANSI color helper with safe no-op fallback."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)


def _enable_windows_ansi() -> bool:
    """Enable virtual terminal processing on Windows consoles when supported."""
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle in (0, -1):
            return False
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        enable_vt = 0x0004
        if mode.value & enable_vt:
            return True
        return bool(kernel32.SetConsoleMode(handle, mode.value | enable_vt))
    except (AttributeError, OSError):
        return False


def supports_color(stream: TextIO, disable_color: bool = False) -> bool:
    """Return True if ANSI color codes should be emitted to `stream`."""
    if disable_color or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    return _enable_windows_ansi()


def _format_bool(value: Optional[bool]) -> Optional[str]:
    if value is None:
        return None
    return "Yes" if value else "No"


def _join_pair(primary: Optional[str], code: Optional[str]) -> Optional[str]:
    if primary and code and primary != code:
        return f"{primary} ({code})"
    return primary or code


def _format_ms(value: Optional[float]) -> str:
    if value is None:
        return "-"
    if value < 1.0:
        return "<1"
    return f"{value:.1f}"


def _build_rtt_bar(avg_ms: Optional[float], scale_ms: float, width: int = 10) -> str:
    if avg_ms is None or scale_ms <= 0:
        return "[" + "." * width + "]"
    ratio = max(0.0, min(1.0, avg_ms / scale_ms))
    filled = max(1, int(round(ratio * width))) if avg_ms > 0 else 0
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def _format_hop_info(hop: HopResult) -> str:
    parts: list[str] = []
    if hop.geo is not None:
        geo = hop.geo
        loc_bits = [b for b in (geo.city, geo.country_code or geo.country) if b]
        if loc_bits:
            parts.append(", ".join(loc_bits))
        net_label = geo.as_name or geo.asn or geo.isp
        if geo.asn and geo.as_name and geo.asn.startswith("AS"):
            asn_num = geo.asn.split()[0]
            net_label = f"{asn_num} {geo.as_name}"
        if net_label:
            parts.append(net_label)
        elif geo.isp:
            parts.append(geo.isp)
        if geo.proxy:
            parts.append("[PROXY]")
        if geo.hosting:
            parts.append("[HOSTING]")
        if geo.mobile:
            parts.append("[MOBILE]")
    elif hop.ip_scope and hop.ip_scope != "public":
        parts.append(hop.ip_scope.upper())

    for anomaly in hop.anomalies:
        badge = f"[{anomaly.upper()}]"
        if badge not in parts:
            parts.append(badge)
    return " | ".join(parts) if parts else ""


def _color_rtt(value: Optional[float], text: str, palette: Palette) -> str:
    if value is None:
        return palette.dim(text)
    if value < 50.0:
        return palette.green(text)
    if value < 150.0:
        return palette.yellow(text)
    return palette.red(text)


def _color_loss(loss_pct: float, text: str, palette: Palette) -> str:
    if loss_pct <= 0.0:
        return palette.green(text)
    if loss_pct < 50.0:
        return palette.yellow(text)
    return palette.red(text)


def format_result_table(
    result: IPResult,
    palette: Palette,
    show_map: bool = False,
) -> str:
    """Render a single IPResult as an aligned key-value table."""
    lines: list[str] = [palette.dim(SEPARATOR)]

    if not result.ok:
        header = f"Target      : {result.target}"
        lines.append(palette.bold(header))
        lines.append(palette.red("Status      : Error"))
        lines.append(palette.red(f"Message     : {result.error or 'Unknown error'}"))
        lines.append(palette.dim(SEPARATOR))
        return "\n".join(lines)

    flags: list[str] = []
    if result.mobile:
        flags.append("Mobile")
    if result.proxy:
        flags.append("Proxy/VPN")
    if result.hosting:
        flags.append("Hosting/DC")

    ip_meta = None
    if result.ip_version is not None:
        ip_meta = f"IPv{result.ip_version}"
        if result.ip_scope:
            ip_meta = f"{ip_meta} ({result.ip_scope})"

    timezone_text = _join_pair(result.timezone, result.utc_offset)

    fields: list[tuple[str, Optional[str]]] = [
        ("Query", result.query),
        ("Target", result.target if result.target not in (result.query, result.hostname) else None),
        ("Hostname", result.hostname),
        ("Type", ip_meta),
        ("Continent", _join_pair(result.continent, result.continent_code)),
        ("Country", _join_pair(result.country, result.country_code)),
        ("Region", _join_pair(result.region_name, result.region)),
        ("City", result.city),
        ("District", result.district),
        ("ZIP", result.zip_code),
        ("Latitude", f"{result.latitude:.6f}" if result.latitude is not None else None),
        ("Longitude", f"{result.longitude:.6f}" if result.longitude is not None else None),
        ("Map", result.map_url if show_map else None),
        ("Timezone", timezone_text),
        ("Currency", result.currency),
        ("ISP", result.isp),
        ("Org", result.org),
        ("AS", result.asn),
        ("AS Name", result.as_name),
        ("Reverse DNS", result.reverse_dns),
        ("Flags", ", ".join(flags) if flags else (_format_bool(False) if result.provider == "ip-api" else None)),
        ("Source", result.provider),
    ]

    for label, value in fields:
        if value is None or value == "":
            continue
        if label == "Flags" and value == "No":
            value = "None detected"
        if label == "Query":
            formatted_value = palette.green(value)
        elif label == "Map":
            formatted_value = palette.cyan(value)
        elif label == "Source":
            formatted_value = palette.dim(value)
        else:
            formatted_value = value
        lines.append(f"{palette.bold(f'{label:<12}')}: {formatted_value}")

    if result.ip_scope and result.ip_scope != "public" and result.provider == "local":
        lines.append(palette.yellow("Note        : Non-public address; geolocation lookup skipped."))

    lines.append(palette.dim(SEPARATOR))
    return "\n".join(lines)


def format_tables(
    results: Sequence[IPResult],
    palette: Palette,
    show_banner: bool = False,
    show_map: bool = False,
) -> str:
    """Format one or more results as human-readable tables."""
    parts: list[str] = []
    if show_banner:
        parts.append(palette.cyan(BANNER))
        parts.append(palette.dim(f"v{__version__}  |  Cross-platform IP geolocation & network lookup"))
    for result in results:
        parts.append(format_result_table(result, palette=palette, show_map=show_map))
    return "\n".join(parts) + "\n"


def format_trace_table(
    result: TraceResult,
    palette: Palette,
    show_banner: bool = False,
    show_map: bool = False,
) -> str:
    """Format a TraceResult as a colorized diagnostic table with RTT bars and summary."""
    lines: list[str] = []
    if show_banner:
        lines.append(palette.cyan(BANNER))
        lines.append(palette.dim(f"v{__version__}  |  Next-gen parallel traceroute & path diagnostics"))

    lines.append(palette.dim(TRACE_SEPARATOR))

    if not result.ok:
        lines.append(palette.bold(f"Target      : {result.target}"))
        lines.append(palette.red("Status      : Error"))
        lines.append(palette.red(f"Message     : {result.error}"))
        lines.append(palette.dim(TRACE_SEPARATOR))
        return "\n".join(lines) + "\n"

    header_target = f"{result.target} ({result.resolved_ip})" if result.target != result.resolved_ip else result.target
    family_label = f"IPv{result.ip_version}" if result.ip_version else "IP"
    lines.append(
        f"{palette.bold('Trace to')} {palette.green(header_target)}  "
        f"{palette.dim(f'[{family_label} | {result.method} | max {result.max_hops} hops | {result.rounds} round(s)]')}"
    )
    lines.append(palette.dim(TRACE_SEPARATOR))
    lines.append(
        palette.bold(
            f"{'Hop':>3}  {'Host / IP':<34} {'Loss%':>6} {'Snt':>3} "
            f"{'Avg':>5} {'Min':>5} {'Max':>5} {'Jit':>5}  {'RTT':<12} {'Network / Location'}"
        )
    )
    lines.append(palette.dim("-" * len(TRACE_SEPARATOR)))

    avg_values = [h.avg_ms for h in result.hops if h.avg_ms is not None]
    scale_ms = max(avg_values) if avg_values else 100.0
    scale_ms = max(scale_ms, 20.0)

    for hop in result.hops:
        if not hop.primary_ip:
            host_display = "* * * (no reply)"
            host_col = palette.dim(f"{host_display:<34}")
        else:
            if hop.hostname and hop.hostname != hop.primary_ip:
                raw_host = f"{hop.hostname} ({hop.primary_ip})"
            else:
                raw_host = hop.primary_ip
            if len(raw_host) > 34:
                raw_host = raw_host[:31] + "..."
            host_col = f"{raw_host:<34}"
            if hop.primary_ip == result.resolved_ip:
                host_col = palette.green(host_col)

        loss_text = f"{hop.loss_pct:5.1f}%"
        avg_text = f"{_format_ms(hop.avg_ms):>5}"
        min_text = f"{_format_ms(hop.min_ms):>5}"
        max_text = f"{_format_ms(hop.max_ms):>5}"
        jit_text = f"{_format_ms(hop.jitter_ms):>5}"
        bar_text = _build_rtt_bar(hop.avg_ms, scale_ms)
        info_text = _format_hop_info(hop)

        if "loop" in hop.anomalies or "spike" in hop.anomalies:
            info_text = palette.red(info_text)
        elif "loss" in hop.anomalies or "ecmp" in hop.anomalies:
            info_text = palette.yellow(info_text)
        elif hop.ip_scope and hop.ip_scope != "public":
            info_text = palette.dim(info_text)

        lines.append(
            f"{hop.ttl:>3}  {host_col} {_color_loss(hop.loss_pct, loss_text, palette)} {hop.sent:>3} "
            f"{_color_rtt(hop.avg_ms, avg_text, palette)} {min_text} {max_text} {jit_text}  "
            f"{_color_rtt(hop.avg_ms, bar_text, palette)} {info_text}"
        )

        # Show secondary ECMP router IPs cleanly underneath.
        for alt_ip in hop.ips[1:]:
            lines.append(f"     {palette.dim(f'+-> {alt_ip} (alt path)')}")

    lines.append(palette.dim("-" * len(TRACE_SEPARATOR)))

    # Summary footer
    if result.reached:
        status_text = palette.green(f"Reached {result.resolved_ip} in {len(result.hops)} hop(s)")
    elif result.tcp_check and result.tcp_check.reachable:
        status_text = palette.yellow(
            f"ICMP blocked after {len(result.hops)} hop(s), "
            f"but TCP/{result.tcp_check.port} reachable ({result.tcp_check.rtt_ms:.1f} ms)"
        )
    else:
        status_text = palette.red(f"Destination not reached within {len(result.hops)} hop(s)")

    lines.append(f"{palette.bold('Summary')}     : {status_text}  |  elapsed {result.elapsed_ms / 1000.0:.2f}s")

    if result.countries:
        lines.append(f"{palette.bold('Countries')}   : {' -> '.join(result.countries)}")
    if result.asns:
        lines.append(f"{palette.bold('Networks')}    : {len(result.asns)} ASN(s) ({', '.join(result.asns[:5])})")
    if result.bottleneck_ttl is not None:
        lines.append(palette.yellow(f"Bottleneck  : Hop {result.bottleneck_ttl} showed the largest latency spike"))
    if result.loops:
        loop_desc = ", ".join(f"{item['ip']} at hops {item['ttls']}" for item in result.loops)
        lines.append(palette.red(f"Loop alert  : {loop_desc}"))
    if result.tcp_check is not None:
        if result.tcp_check.reachable and result.reached:
            lines.append(
                f"{palette.bold('TCP check')}   : {palette.green(f'Port {result.tcp_check.port} reachable ({result.tcp_check.rtt_ms:.1f} ms)')}"
            )
        elif not result.tcp_check.reachable:
            lines.append(
                palette.dim(f"TCP check   : Port {result.tcp_check.port} unreachable ({result.tcp_check.error or 'failed'})")
            )

    if show_map:
        dest_hop = next((h for h in reversed(result.hops) if h.geo and h.geo.map_url), None)
        if dest_hop and dest_hop.geo and dest_hop.geo.map_url:
            lines.append(f"{palette.bold('Dest Map')}    : {palette.cyan(dest_hop.geo.map_url)}")

    lines.append(palette.dim(TRACE_SEPARATOR))
    return "\n".join(lines) + "\n"


def format_json(results: Sequence[IPResult]) -> str:
    """Format results as pretty-printed JSON (object for 1 result, array otherwise)."""
    payload = results[0].to_dict() if len(results) == 1 else [r.to_dict() for r in results]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def format_trace_json(result: TraceResult) -> str:
    """Format a TraceResult as pretty-printed JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def format_csv(results: Sequence[IPResult]) -> str:
    """Format results as CSV with consistent column headers."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for result in results:
        writer.writerow(result.to_csv_row())
    return buffer.getvalue()


def format_trace_csv(result: TraceResult) -> str:
    """Format a TraceResult as CSV (one row per hop)."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=TRACE_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for row in result.to_csv_rows():
        writer.writerow(row)
    return buffer.getvalue()


def get_default_stream() -> TextIO:
    return sys.stdout
