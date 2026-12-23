"""Terminal formatting: colors, pretty JSON, timing waterfall, audit, progress bar."""

from __future__ import annotations

import ctypes
import json
import os
import re
import sys
from typing import Optional, Sequence, TextIO

from .models import FetchResult

_JSON_TOKEN_RE = re.compile(
    r'("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)'
)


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

    def blue(self, text: str) -> str:
        return self._wrap("34", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)


def _enable_windows_ansi(stream_id: int = -11) -> bool:
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(stream_id)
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
    if disable_color or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    stream_id = -12 if stream is sys.stderr else -11
    return _enable_windows_ansi(stream_id)


def human_bytes(num_bytes: Optional[float]) -> str:
    if num_bytes is None:
        return "-"
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(val) < 1024.0 or unit == "TB":
            return f"{val:.0f} {unit}" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def human_duration(ms: Optional[float]) -> str:
    if ms is None:
        return "-"
    if ms < 1000.0:
        return f"{ms:.1f} ms"
    return f"{ms / 1000.0:.2f} s"


def _status_color(code: Optional[int], text: str, palette: Palette) -> str:
    if code is None:
        return palette.red(text)
    if 200 <= code < 300:
        return palette.green(text)
    if 300 <= code < 400:
        return palette.cyan(text)
    if 400 <= code < 500:
        return palette.yellow(text)
    return palette.red(text)


def colorize_json(text: str, palette: Palette) -> str:
    if not palette.enabled:
        return text

    def _repl(match: re.Match[str]) -> str:
        str_tok, colon, bool_tok, num_tok = match.groups()
        if str_tok is not None:
            if colon is not None:
                return f"{palette.cyan(str_tok)}{colon}"
            return palette.green(str_tok)
        if bool_tok is not None:
            return palette.yellow(bool_tok)
        if num_tok is not None:
            return palette.blue(num_tok)
        return match.group(0)

    return _JSON_TOKEN_RE.sub(_repl, text)


def format_pretty_json(raw_bytes: bytes, palette: Palette) -> Optional[str]:
    """Pretty-print UTF-8 JSON bytes if valid; otherwise return None."""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    formatted = json.dumps(parsed, indent=2, ensure_ascii=False)
    return colorize_json(formatted, palette) + "\n"


def format_headers_block(result: FetchResult, palette: Palette) -> str:
    lines: list[str] = []
    status_line = f"{result.http_version or 'HTTP'} {result.status_code} {result.reason or ''}".strip()
    lines.append(_status_color(result.status_code, palette.bold(status_line), palette))
    for k, v in result.headers:
        lines.append(f"{palette.cyan(k)}: {v}")
    return "\n".join(lines) + "\n"


def _timing_bar(value_ms: Optional[float], total_ms: float, width: int = 24) -> str:
    if value_ms is None or total_ms <= 0:
        return "." * width
    ratio = max(0.0, min(1.0, value_ms / total_ms))
    filled = max(1, int(round(ratio * width))) if value_ms > 0 else 0
    return "#" * filled + "-" * (width - filled)


def format_diagnostics(
    result: FetchResult,
    palette: Palette,
    show_timing: bool = False,
    show_info: bool = False,
    show_audit: bool = False,
    show_redirects: bool = True,
) -> str:
    """Format diagnostic metadata (redirects, timing waterfall, TLS/Geo, audit, checksum)."""
    lines: list[str] = []
    sep = "=" * 76
    sub = "-" * 76

    if result.error:
        lines.append(palette.red(f"Error: {result.error}"))
        return "\n".join(lines) + "\n"

    # Compact status summary line
    status_text = _status_color(
        result.status_code,
        f"{result.status_code} {result.reason or ''}".strip(),
        palette,
    )
    meta_parts = [status_text]
    if result.http_version:
        meta_parts.append(result.http_version)
    if result.downloaded_bytes > 0:
        size_str = human_bytes(result.downloaded_bytes)
        if result.timing.bytes_per_sec:
            size_str += f" ({human_bytes(result.timing.bytes_per_sec)}/s)"
        meta_parts.append(size_str)
    if result.timing.total_ms is not None:
        meta_parts.append(human_duration(result.timing.total_ms))
    if result.attempts > 1:
        meta_parts.append(f"{result.attempts} attempts")
    if result.parts_used > 1:
        meta_parts.append(f"{result.parts_used} parts")
    if result.resumed_from > 0:
        meta_parts.append(f"resumed +{human_bytes(result.resumed_from)}")
    lines.append("  |  ".join(meta_parts))

    if result.saved_path:
        saved_line = f"Saved: {result.saved_path}"
        if result.sha256:
            saved_line += f"  (sha256: {result.sha256[:16]}...)"
        lines.append(palette.green(saved_line))

    if result.checksum_ok is True:
        lines.append(palette.green(f"Checksum: OK ({result.sha256})"))
    elif result.checksum_ok is False:
        lines.append(palette.red(f"Checksum: MISMATCH (got {result.sha256})"))

    # Redirect waterfall
    if show_redirects and result.redirects:
        lines.append(palette.dim(sub))
        lines.append(palette.bold(f"Redirects ({len(result.redirects)} hop(s)):"))
        for idx, hop in enumerate(result.redirects, start=1):
            code_col = _status_color(hop.status_code, str(hop.status_code), palette)
            lines.append(f"  {idx}. {code_col} {hop.url} -> {hop.location}  {palette.dim(f'({hop.elapsed_ms:.1f} ms)')}")

    # GeoIP + TLS context
    if show_info:
        lines.append(palette.dim(sub))
        if result.resolved_ip:
            ip_line = f"Server IP : {result.resolved_ip}"
            if result.geo:
                loc = ", ".join(b for b in (result.geo.city, result.geo.country_code) if b)
                extra = " | ".join(b for b in (loc, result.geo.asn or result.geo.isp) if b)
                if extra:
                    ip_line += f"  ({extra})"
            lines.append(ip_line)
        if result.tls_info:
            tls = result.tls_info
            ver_bits = f"{tls.version or 'TLS'} | {tls.cipher or '-'}"
            if tls.cipher_bits:
                ver_bits += f" ({tls.cipher_bits}-bit)"
            if tls.alpn:
                ver_bits += f" | ALPN: {tls.alpn}"
            lines.append(f"TLS       : {ver_bits}")
            if tls.issuer or tls.days_remaining is not None:
                exp = f"expires in {tls.days_remaining}d" if tls.days_remaining is not None else ""
                if tls.days_remaining is not None and tls.days_remaining < 30:
                    exp = palette.yellow(exp)
                lines.append(f"Cert      : {tls.subject or '-'}  |  Issuer: {tls.issuer or '-'}  {exp}")

    # Timing waterfall
    if show_timing:
        t = result.timing
        total = t.total_ms or 1.0
        lines.append(palette.dim(sep))
        lines.append(palette.bold("Timing Waterfall"))
        lines.append(palette.dim(sub))
        phases = (
            ("DNS Lookup", t.dns_ms),
            ("TCP Connect", t.tcp_ms),
            ("TLS Handshake", t.tls_ms),
            ("TTFB (Wait)", t.ttfb_ms),
            ("Download", t.download_ms),
            ("Total", t.total_ms),
        )
        for label, val in phases:
            if val is None and label == "TLS Handshake":
                continue
            bar = _timing_bar(val, total)
            lines.append(f"  {label:<14} [{palette.cyan(bar)}]  {human_duration(val):>10}")
        lines.append(palette.dim(sep))

    # Security header audit
    if show_audit and result.audit is not None:
        audit = result.audit
        grade_col = (
            palette.green(audit.grade)
            if audit.grade in ("A", "B")
            else (palette.yellow(audit.grade) if audit.grade == "C" else palette.red(audit.grade))
        )
        lines.append(palette.dim(sep))
        lines.append(f"{palette.bold('Security Header Audit')}  |  Grade: {palette.bold(grade_col)} ({audit.score}/100)")
        lines.append(palette.dim(sub))
        for chk in audit.checks:
            st = chk["status"]
            if st == "pass":
                badge = palette.green("PASS   ")
            elif st == "warn":
                badge = palette.yellow("WARN   ")
            elif st == "n/a":
                badge = palette.dim("N/A    ")
            else:
                badge = palette.red("MISSING")
            detail = chk["detail"]
            if len(detail) > 44:
                detail = detail[:41] + "..."
            lines.append(f"  {badge}  {chk['header']:<28} {detail}")
        lines.append(palette.dim(sep))

    return "\n".join(lines) + "\n"


def format_meta_json(results: Sequence[FetchResult]) -> str:
    payload = results[0].to_dict() if len(results) == 1 else [r.to_dict() for r in results]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


class ProgressPrinter:
    """Single-line stderr progress renderer for interactive terminals."""

    def __init__(self, stream: TextIO = sys.stderr, enabled: bool = True) -> None:
        self.stream = stream
        self.enabled = enabled and hasattr(stream, "isatty") and stream.isatty()
        self._last_len = 0

    def update(self, received: int, total: Optional[int], rate_bps: float) -> None:
        if not self.enabled:
            return
        if total and total > 0:
            pct = min(100.0, (received / total) * 100.0)
            filled = int(round((pct / 100.0) * 20))
            bar = "#" * filled + "-" * (20 - filled)
            remaining = max(0, total - received)
            eta = f"{remaining / rate_bps:.1f}s" if rate_bps > 0 else "?"
            line = f"[{bar}] {pct:5.1f}%  {human_bytes(received)}/{human_bytes(total)}  {human_bytes(rate_bps)}/s  ETA {eta}"
        else:
            line = f"Downloaded {human_bytes(received)}  {human_bytes(rate_bps)}/s"
        pad = " " * max(0, self._last_len - len(line))
        self.stream.write("\r" + line + pad)
        self.stream.flush()
        self._last_len = len(line)

    def finish(self) -> None:
        if self.enabled and self._last_len > 0:
            self.stream.write("\n")
            self.stream.flush()
            self._last_len = 0
