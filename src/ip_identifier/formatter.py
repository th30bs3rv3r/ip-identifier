"""Output formatting (ASCII banner, ANSI colors, table, JSON, CSV)."""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .models import CSV_FIELDS, IPResult

BANNER = r"""
 ___ ____     ___ ____  _____ _   _ _____ ___ _____ ___ _____ ____
|_ _|  _ \   |_ _|  _ \| ____| \ | |_   _|_ _|  ___|_ _| ____|  _ \
 | || |_) |   | || | | |  _| |  \| | | |  | || |_   | ||  _| | |_) |
 | ||  __/    | || |_| | |___| |\  | | |  | ||  _|  | || |___|  _ <
|___|_|      |___|____/|_____|_| \_| |_| |___|_|   |___|_____|_| \_\
""".strip("\n")

SEPARATOR = "=" * 68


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
        lines.append(palette.red(f"Status      : Error"))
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


def format_json(results: Sequence[IPResult]) -> str:
    """Format results as pretty-printed JSON (object for 1 result, array otherwise)."""
    payload = results[0].to_dict() if len(results) == 1 else [r.to_dict() for r in results]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def format_csv(results: Sequence[IPResult]) -> str:
    """Format results as CSV with consistent column headers."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for result in results:
        writer.writerow(result.to_csv_row())
    return buffer.getvalue()


def get_default_stream() -> TextIO:
    return sys.stdout
