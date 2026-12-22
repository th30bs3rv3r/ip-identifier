"""Command-line interface for ip-identifier and ip-trace."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .formatter import (
    Palette,
    format_csv,
    format_json,
    format_tables,
    format_trace_csv,
    format_trace_json,
    format_trace_table,
    supports_color,
)
from .models import IPResult, TraceResult
from .providers import DEFAULT_TIMEOUT, VALID_PROVIDERS, lookup_target
from .tracer import (
    DEFAULT_MAX_HOPS,
    DEFAULT_PROBE_TIMEOUT,
    DEFAULT_PROBES,
    DEFAULT_TCP_PORT,
    DEFAULT_WATCH_INTERVAL,
    DEFAULT_WORKERS,
    trace_target,
    watch_trace,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ip-identifier",
        description=(
            "Cross-platform IPv4/IPv6 geolocation and network information tool. "
            "Run with no targets (or 'me') to inspect your own public IP. "
            "Use 'ip-identifier trace <target>' (or 'ip-trace <target>') for parallel traceroute."
        ),
        epilog=(
            "Examples:\n"
            "  ip-identifier 8.8.8.8\n"
            "  ip-identifier 2001:4860:4860::8888 example.com\n"
            "  ip-identifier --https --map 1.1.1.1\n"
            "  ip-identifier -f targets.txt --csv -o results.csv\n"
            "  echo 8.8.8.8 | ip-identifier -f - --json\n"
            "  ip-identifier trace 8.8.8.8 --map\n"
            "  ip-identifier trace example.com --watch --count 5\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="IP address(es), domain name(s), URL(s), or 'me' for self-lookup.",
    )
    parser.add_argument(
        "-f",
        "--file",
        dest="input_file",
        metavar="PATH",
        help="Read targets from a file (one per line, # comments ignored; use '-' for stdin).",
    )
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default="auto",
        help="Geolocation provider (default: auto -> tries ip-api, falls back to ipwho).",
    )
    parser.add_argument(
        "--https",
        action="store_true",
        help="Shortcut for --provider ipwho (uses HTTPS with no API key).",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON.",
    )
    output_group.add_argument(
        "--csv",
        action="store_true",
        help="Output results as CSV.",
    )
    parser.add_argument(
        "-o",
        "--output",
        dest="output_file",
        metavar="PATH",
        help="Write formatted output to a file instead of stdout.",
    )
    parser.add_argument(
        "--map",
        action="store_true",
        help="Include an OpenStreetMap URL in table output.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT:g}).",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Hide the ASCII banner in table output.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors (also respects the NO_COLOR environment variable).",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def build_trace_parser(prog: str = "ip-identifier trace") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description=(
            "Parallel, GeoIP/ASN-enriched traceroute for Windows and Linux "
            "with loss/jitter stats, ECMP & loop detection, and TCP reachability check."
        ),
        epilog=(
            "Examples:\n"
            f"  {prog} 8.8.8.8\n"
            f"  {prog} https://example.com --map\n"
            f"  {prog} -6 2001:4860:4860::8888\n"
            f"  {prog} 1.1.1.1 --watch --count 5 --interval 0.5\n"
            f"  {prog} 8.8.8.8 --json -o trace.json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="Destination IP address, domain name, or URL.")
    parser.add_argument(
        "-m",
        "--max-hops",
        type=int,
        default=DEFAULT_MAX_HOPS,
        metavar="N",
        help=f"Maximum number of hops to probe (default: {DEFAULT_MAX_HOPS}).",
    )
    parser.add_argument(
        "-q",
        "--queries",
        type=int,
        default=DEFAULT_PROBES,
        metavar="N",
        help=f"Number of probes per hop (default: {DEFAULT_PROBES}).",
    )
    parser.add_argument(
        "-w",
        "--timeout",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT,
        metavar="SECONDS",
        help=f"Per-probe timeout in seconds (default: {DEFAULT_PROBE_TIMEOUT:g}).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        metavar="N",
        help=f"Maximum concurrent probes (default: {DEFAULT_WORKERS}).",
    )
    parser.add_argument(
        "-n",
        "--no-dns",
        action="store_true",
        help="Skip reverse DNS lookups for hop IPs.",
    )
    parser.add_argument(
        "--no-geo",
        action="store_true",
        help="Skip batch GeoIP/ASN enrichment for hop IPs.",
    )
    family_group = parser.add_mutually_exclusive_group()
    family_group.add_argument("-4", dest="ipv4_only", action="store_true", help="Force IPv4.")
    family_group.add_argument("-6", dest="ipv6_only", action="store_true", help="Force IPv6.")
    parser.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default="auto",
        help="GeoIP provider for hop enrichment (default: auto).",
    )
    parser.add_argument(
        "--https",
        action="store_true",
        help="Shortcut for --provider ipwho (uses HTTPS with no API key).",
    )
    parser.add_argument(
        "--tcp-port",
        type=int,
        default=None,
        metavar="PORT",
        help=f"Run a TCP reachability check on PORT (default auto-check uses {DEFAULT_TCP_PORT} if ICMP blocked).",
    )
    parser.add_argument(
        "--no-tcp-check",
        action="store_true",
        help="Disable automatic TCP reachability check when ICMP is blocked.",
    )
    parser.add_argument(
        "--watch",
        action="store_true",
        help="Continuous MTR-style mode (accumulates stats across rounds until Ctrl+C or --count).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=None,
        metavar="N",
        help="Number of rounds to run in --watch mode (default: unlimited until Ctrl+C).",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_WATCH_INTERVAL,
        metavar="SECONDS",
        help=f"Delay between rounds in --watch mode (default: {DEFAULT_WATCH_INTERVAL:g}).",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument("--json", action="store_true", help="Output trace result as JSON.")
    output_group.add_argument("--csv", action="store_true", help="Output trace hops as CSV.")
    parser.add_argument(
        "-o",
        "--output",
        dest="output_file",
        metavar="PATH",
        help="Write formatted output to a file instead of stdout.",
    )
    parser.add_argument(
        "--map",
        action="store_true",
        help="Include destination OpenStreetMap URL in table output.",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Hide the ASCII banner in table output.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors (also respects NO_COLOR).",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _parse_lines(lines: Sequence[str]) -> list[str]:
    parsed: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parsed.append(stripped)
    return parsed


def load_targets(
    positional: Sequence[str],
    input_file: Optional[str],
    stdin: TextIO = sys.stdin,
) -> list[str]:
    """Combine positional targets and optional file/stdin targets."""
    targets = [t.strip() for t in positional if t.strip()]
    if input_file:
        if input_file == "-":
            targets.extend(_parse_lines(stdin.read().splitlines()))
        else:
            path = Path(input_file)
            if not path.is_file():
                raise OSError(f"Target file not found: {input_file}")
            content = path.read_text(encoding="utf-8", errors="replace")
            targets.extend(_parse_lines(content.splitlines()))
    if not targets:
        return ["me"]
    return targets


def run_lookups(
    targets: Sequence[str],
    provider: str,
    timeout: float,
) -> list[IPResult]:
    """Run lookups concurrently while preserving input order."""
    if len(targets) == 1:
        return [lookup_target(targets[0], provider=provider, timeout=timeout)]
    max_workers = min(4, len(targets))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        return list(
            executor.map(
                lambda t: lookup_target(t, provider=provider, timeout=timeout),
                targets,
            )
        )


def _render_trace(
    result: TraceResult,
    as_json: bool,
    as_csv: bool,
    palette: Palette,
    show_banner: bool,
    show_map: bool,
) -> str:
    if as_json:
        return format_trace_json(result)
    if as_csv:
        return format_trace_csv(result)
    return format_trace_table(result, palette=palette, show_banner=show_banner, show_map=show_map)


def trace_main(argv: Optional[Sequence[str]] = None, prog: str = "ip-trace") -> int:
    parser = build_trace_parser(prog=prog)
    args = parser.parse_args(argv)

    if args.max_hops < 1 or args.max_hops > 255:
        parser.error("--max-hops must be between 1 and 255")
    if args.queries < 1:
        parser.error("--queries must be at least 1")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    if args.interval < 0:
        parser.error("--interval cannot be negative")
    if args.count is not None and args.count < 1:
        parser.error("--count must be at least 1")
    if args.tcp_port is not None and not (1 <= args.tcp_port <= 65535):
        parser.error("--tcp-port must be between 1 and 65535")

    family: Optional[int] = None
    if args.ipv4_only:
        family = socket.AF_INET
    elif args.ipv6_only:
        family = socket.AF_INET6

    provider = "ipwho" if args.https else args.provider
    force_tcp = args.tcp_port is not None
    tcp_port: Optional[int] = None if args.no_tcp_check and not force_tcp else (args.tcp_port or DEFAULT_TCP_PORT)
    auto_tcp = not args.no_tcp_check

    is_file_output = bool(args.output_file)
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    use_color = False if (is_file_output or args.json or args.csv) else supports_color(sys.stdout, args.no_color)
    show_banner = not args.no_banner and not is_file_output and not args.json and not args.csv and is_tty
    palette = Palette(enabled=use_color)

    if args.watch:
        def _on_round(round_result: TraceResult) -> None:
            if args.json or args.csv or is_file_output or not is_tty:
                return
            if use_color:
                sys.stdout.write("\033[2J\033[H")
            sys.stdout.write(
                format_trace_table(round_result, palette=palette, show_banner=show_banner, show_map=args.map)
            )
            sys.stdout.flush()

        result = watch_trace(
            args.target,
            on_round=_on_round,
            count=args.count,
            interval=args.interval,
            max_hops=args.max_hops,
            timeout=args.timeout,
            workers=args.workers,
            family=family,
            do_dns=not args.no_dns,
            do_geo=not args.no_geo,
            provider=provider,
            tcp_port=tcp_port,
            auto_tcp_check=auto_tcp,
            force_tcp_check=force_tcp,
        )
        rendered = _render_trace(result, args.json, args.csv, palette, show_banner, args.map)
        if args.output_file:
            try:
                Path(args.output_file).write_text(rendered, encoding="utf-8")
            except OSError as exc:
                print(f"Error writing output file '{args.output_file}': {exc}", file=sys.stderr)
                return 2
        elif args.json or args.csv or not is_tty or not result.ok:
            sys.stdout.write(rendered)
        return 0 if result.ok else 1

    result = trace_target(
        args.target,
        max_hops=args.max_hops,
        probes_per_hop=args.queries,
        timeout=args.timeout,
        workers=args.workers,
        family=family,
        do_dns=not args.no_dns,
        do_geo=not args.no_geo,
        provider=provider,
        tcp_port=tcp_port,
        auto_tcp_check=auto_tcp,
        force_tcp_check=force_tcp,
    )
    rendered = _render_trace(result, args.json, args.csv, palette, show_banner, args.map)

    if args.output_file:
        try:
            Path(args.output_file).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{args.output_file}': {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)

    return 0 if result.ok else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "trace":
        return trace_main(raw_argv[1:], prog="ip-identifier trace")

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")

    try:
        targets = load_targets(args.targets, args.input_file)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    provider = "ipwho" if args.https else args.provider
    results = run_lookups(targets, provider=provider, timeout=args.timeout)

    if args.json:
        rendered = format_json(results)
    elif args.csv:
        rendered = format_csv(results)
    else:
        is_file_output = bool(args.output_file)
        use_color = (
            False
            if is_file_output
            else supports_color(sys.stdout, disable_color=args.no_color)
        )
        show_banner = (
            not args.no_banner
            and not is_file_output
            and hasattr(sys.stdout, "isatty")
            and sys.stdout.isatty()
        )
        palette = Palette(enabled=use_color)
        rendered = format_tables(
            results,
            palette=palette,
            show_banner=show_banner,
            show_map=args.map,
        )

    if args.output_file:
        try:
            Path(args.output_file).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{args.output_file}': {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)

    return 0 if all(r.ok for r in results) else 1
