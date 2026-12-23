"""Command-line interface for ip-identifier and ip-trace."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .dns_client import (
    DEFAULT_DNS_TIMEOUT,
    DEFAULT_DOH_URL,
    VALID_DNS_TYPES,
    compare_dns,
    is_dns_consistent,
    query_dns,
    query_dns_all,
    query_doh,
)
from .formatter import (
    Palette,
    format_csv,
    format_dns_compare_table,
    format_dns_csv,
    format_dns_json,
    format_dns_table,
    format_json,
    format_ping_csv,
    format_ping_json,
    format_ping_table,
    format_tables,
    format_tls_csv,
    format_tls_json,
    format_tls_table,
    format_trace_csv,
    format_trace_json,
    format_trace_table,
    supports_color,
)
from .models import IPResult, PingTargetResult, TraceResult
from .pinger import (
    DEFAULT_PING_COUNT,
    DEFAULT_PING_INTERVAL,
    DEFAULT_PING_TIMEOUT,
    DEFAULT_TCP_PING_PORT,
    ping_targets,
    watch_ping,
)
from .providers import DEFAULT_TIMEOUT, VALID_PROVIDERS, lookup_target
from .tls_inspector import DEFAULT_TLS_TIMEOUT, DEFAULT_WARN_DAYS, inspect_tls_targets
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
        prog="nwtools",
        usage="nwtools [OPTIONS] [TARGET ...]  |  nwtools <COMMAND> [ARGS ...]",
        description=(
            "Cross-platform networking toolkit (Windows, Linux, macOS, Termux)\n"
            "with zero runtime dependencies.\n\n"
            "Run with no targets (or 'me') to inspect your own public IP.\n"
            "Subcommands: lookup, trace, ping, dns, tls, fetch."
        ),
        epilog=(
            "Commands (legacy aliases also installed):\n"
            "  lookup  (default, alias: ip-identifier)    IPv4/IPv6/domain/URL geolocation\n"
            "  trace   (alias: ip-trace)                  Parallel, GeoIP/ASN-enriched traceroute\n"
            "  ping    (aliases: -ping, --ping, ip-ping)  Parallel multi-target ICMP/TCP ping\n"
            "  dns     (alias: ip-dns)                    DNS client (UDP/TCP), DoH, PTR & propagation\n"
            "  tls     (alias: ip-tls)                    TLS handshake, cert expiry & protocol audit\n"
            "  fetch   (alias: ip-fetch)                  Timed HTTP/HTTPS client & parallel downloader\n"
            "\n"
            "Subcommand Key Flags (run 'nwtools <cmd> --help' for all options):\n"
            "  trace : -m/--max-hops N  -q/--queries N  -w/--timeout S  --workers N\n"
            "          -4 | -6  -n/--no-dns  --no-geo  --tcp-port PORT  --no-tcp-check\n"
            "          --watch [--count N] [--interval S]  --map  --json | --csv  -o PATH\n"
            "  ping  : -c/-n/--count N  -t/--watch (until Ctrl+C)  -i/--interval S\n"
            "          -w/--timeout S  -4 | -6  --tcp [--port PORT]  --no-geo\n"
            "          --json | --csv  -o PATH\n"
            "  dns   : [TYPE] (A, AAAA, MX, NS, TXT, CNAME, SOA, PTR, CAA, SRV, ALL)\n"
            "          -s/--server IP  @IP  --doh [--doh-url URL]  --compare\n"
            "          -w/--timeout S  --json | --csv  -o PATH\n"
            "  tls   : -p/--port PORT  -w/--timeout S  -4 | -6  --warn-days DAYS\n"
            "          --strict  --protocols  --save-pem PATH  --no-geo  --json | --csv\n"
            "  fetch : -X METHOD  -I/--head  -H K:V  -q K=V  -d DATA  -j K=V|JSON  -F K=V\n"
            "          --bearer TOK  --basic U:P  -o PATH  -O  -c  --parts N  --sha256 H\n"
            "          --timing  --info  --audit  --pick EXPR  --meta-json  --fail\n"
            "\n"
            "Examples:\n"
            "  [Lookup]\n"
            "    nwtools                                  Look up your own public IP\n"
            "    nwtools 8.8.8.8                          IPv4 geolocation & ISP/ASN info\n"
            "    nwtools lookup 2001:4860:4860::8888      IPv6 geolocation lookup\n"
            "    nwtools https://example.com/path         Extract domain, resolve & look up\n"
            "    nwtools -f targets.txt --csv -o out.csv\n"
            "    echo 8.8.8.8 | nwtools -f - --json\n"
            "    nwtools --https --map 1.1.1.1            Use HTTPS provider + map link\n"
            "\n"
            "  [Traceroute]\n"
            "    nwtools trace 8.8.8.8 --map              Parallel GeoIP-enriched trace\n"
            "    nwtools trace -6 2001:4860:4860::8888    Force IPv6 trace\n"
            "    nwtools trace --tcp-port 443 example.com Trace + verify TCP/443 reachability\n"
            "    nwtools trace --watch --count 5 1.1.1.1  MTR-style continuous trace\n"
            "\n"
            "  [Ping]\n"
            "    nwtools ping 8.8.8.8 1.1.1.1             Parallel multi-target ICMP ping\n"
            "    nwtools ping -t 8.8.8.8                  Ping continuously until Ctrl+C\n"
            "    nwtools ping -4 google.com               Resolve IPv4 & ping over IPv4\n"
            "    nwtools ping -6 google.com               Resolve IPv6 & ping over IPv6\n"
            "    nwtools ping example.com --tcp -p 443    TCP connect ping fallback\n"
            "\n"
            "  [DNS]\n"
            "    nwtools dns example.com                  Query A records\n"
            "    nwtools dns google.com MX @1.1.1.1\n"
            "    nwtools dns example.com ALL              Query all common record types\n"
            "    nwtools dns example.com --compare        Check propagation across 4 resolvers\n"
            "    nwtools dns example.com --doh --doh-url https://dns.google/resolve\n"
            "    nwtools dns 8.8.8.8                      Auto reverse PTR lookup\n"
            "\n"
            "  [TLS]\n"
            "    nwtools tls github.com                   Inspect cert, expiry & timings\n"
            "    nwtools tls example.com --protocols      Audit TLSv1.0/1.1/1.2/1.3 support\n"
            "    nwtools tls example.com --strict --warn-days 30\n"
            "    nwtools tls github.com --save-pem cert.pem\n"
            "\n"
            "  [HTTP Fetch]\n"
            "    nwtools fetch https://api.github.com/zen --timing\n"
            "    nwtools fetch https://httpbin.org/post -j name=prince --pick json.name\n"
            "    nwtools fetch https://github.com -I --audit --info\n"
            "    nwtools fetch https://example.com/file.zip -O -c --parts 4 --sha256 <hex>\n"
            "\n"
            "Environment Variables:\n"
            "  NO_COLOR    Disable ANSI color output when set to any non-empty value\n"
            "\n"
            "Exit Codes:\n"
            "  0  All lookups/probes/requests succeeded\n"
            "  1  Failure, checksum mismatch, TLS error, or HTTP >=400 with --fail\n"
            "  2  Invalid CLI usage or file I/O error\n"
            "\n"
            "Run 'nwtools <command> --help' for complete options of any subcommand."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    input_group = parser.add_argument_group("Lookup Target Options")
    input_group.add_argument(
        "targets",
        nargs="*",
        help="IP address(es), domain name(s), URL(s), or 'me' for self-lookup.",
    )
    input_group.add_argument(
        "-f",
        "--file",
        dest="input_file",
        metavar="PATH",
        help="Read targets from a file (one per line, # comments ignored; use '-' for stdin).",
    )
    provider_group = parser.add_argument_group("Provider & Network Options")
    provider_group.add_argument(
        "--provider",
        choices=VALID_PROVIDERS,
        default="auto",
        help="Geolocation provider: auto (ip-api -> ipwho), ip-api, or ipwho (default: auto).",
    )
    provider_group.add_argument(
        "--https",
        action="store_true",
        help="Shortcut for --provider ipwho (encrypted HTTPS, no API key required).",
    )
    provider_group.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=f"HTTP request timeout in seconds (default: {DEFAULT_TIMEOUT:g}).",
    )
    output_section = parser.add_argument_group("Output Options")
    output_group = output_section.add_mutually_exclusive_group()
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Output results as JSON (object for 1 target, array for multiple).",
    )
    output_group.add_argument(
        "--csv",
        action="store_true",
        help="Output results as CSV with headers.",
    )
    output_section.add_argument(
        "-o",
        "--output",
        dest="output_file",
        metavar="PATH",
        help="Write formatted output to a file instead of stdout (disables banner/color).",
    )
    output_section.add_argument(
        "--map",
        action="store_true",
        help="Include an OpenStreetMap URL in table output.",
    )
    output_section.add_argument(
        "--no-banner",
        action="store_true",
        help="Hide the ASCII banner in interactive table output.",
    )
    output_section.add_argument(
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


def _write_or_print(rendered: str, output_file: Optional[str]) -> int:
    if output_file:
        try:
            Path(output_file).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing output file '{output_file}': {exc}", file=sys.stderr)
            return 2
        return 0
    sys.stdout.write(rendered)
    return 0


def build_ping_parser(prog: str = "ip-identifier ping") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Parallel multi-target ICMP/TCP ping with jitter, percentiles, and GeoIP info.",
        epilog=(
            "Examples:\n"
            f"  {prog} 8.8.8.8 1.1.1.1\n"
            f"  {prog} example.com --tcp --port 443 -c 5\n"
            f"  {prog} --watch --interval 1.0 1.1.1.1\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("targets", nargs="+", help="One or more IPs, domains, or URLs.")
    parser.add_argument(
        "-c",
        "-n",
        "--count",
        type=int,
        default=DEFAULT_PING_COUNT,
        metavar="N",
        help=f"Number of probes per target (default: {DEFAULT_PING_COUNT}).",
    )
    parser.add_argument(
        "-i",
        "--interval",
        type=float,
        default=DEFAULT_PING_INTERVAL,
        metavar="SECONDS",
        help=f"Delay between probes in seconds (default: {DEFAULT_PING_INTERVAL:g}).",
    )
    parser.add_argument(
        "-w",
        "--timeout",
        type=float,
        default=DEFAULT_PING_TIMEOUT,
        metavar="SECONDS",
        help=f"Per-probe timeout in seconds (default: {DEFAULT_PING_TIMEOUT:g}).",
    )
    family_group = parser.add_mutually_exclusive_group()
    family_group.add_argument("-4", dest="ipv4_only", action="store_true", help="Force IPv4.")
    family_group.add_argument("-6", dest="ipv6_only", action="store_true", help="Force IPv6.")
    parser.add_argument("--tcp", action="store_true", help="Use TCP connect probes instead of ICMP.")
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=DEFAULT_TCP_PING_PORT,
        metavar="PORT",
        help=f"TCP port for --tcp mode (default: {DEFAULT_TCP_PING_PORT}).",
    )
    parser.add_argument(
        "-t",
        "--watch",
        action="store_true",
        help="Continuous ping mode until Ctrl+C (or -c rounds if passed explicitly).",
    )
    parser.add_argument("--no-geo", action="store_true", help="Skip GeoIP/ASN enrichment.")
    parser.add_argument("--provider", choices=VALID_PROVIDERS, default="auto", help="GeoIP provider.")
    parser.add_argument("--https", action="store_true", help="Shortcut for --provider ipwho.")
    out = parser.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="Output results as JSON.")
    out.add_argument("--csv", action="store_true", help="Output results as CSV.")
    parser.add_argument("-o", "--output", dest="output_file", metavar="PATH", help="Write output to a file.")
    parser.add_argument("--no-banner", action="store_true", help="Hide ASCII banner.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def ping_main(argv: Optional[Sequence[str]] = None, prog: str = "ip-ping") -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    explicit_count = any(a in ("-c", "-n", "--count") or a.startswith("--count=") for a in raw_argv)
    parser = build_ping_parser(prog=prog)
    args = parser.parse_args(raw_argv)

    if args.count < 1:
        parser.error("--count must be at least 1")
    if args.interval < 0:
        parser.error("--interval cannot be negative")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if not (1 <= args.port <= 65535):
        parser.error("--port must be between 1 and 65535")

    family: Optional[int] = socket.AF_INET if args.ipv4_only else (socket.AF_INET6 if args.ipv6_only else None)
    tcp_port: Optional[int] = args.port if args.tcp else None
    provider = "ipwho" if args.https else args.provider

    is_file = bool(args.output_file)
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    use_color = False if (is_file or args.json or args.csv) else supports_color(sys.stdout, args.no_color)
    show_banner = not args.no_banner and not is_file and not args.json and not args.csv and is_tty
    palette = Palette(enabled=use_color)

    if args.watch:
        def _on_round(round_results: list[PingTargetResult], round_num: int) -> None:
            if args.json or args.csv or is_file or not is_tty:
                return
            if use_color:
                sys.stdout.write("\033[2J\033[H")
            sys.stdout.write(format_ping_table(round_results, palette=palette, show_banner=show_banner, rounds=round_num))
            sys.stdout.flush()

        watch_count = args.count if explicit_count else None
        results = watch_ping(
            args.targets,
            on_round=_on_round,
            count=watch_count,
            interval=args.interval,
            timeout=args.timeout,
            family=family,
            tcp_port=tcp_port,
            do_geo=not args.no_geo,
            provider=provider,
        )
        if args.json:
            rendered = format_ping_json(results)
        elif args.csv:
            rendered = format_ping_csv(results)
        else:
            rendered = format_ping_table(results, palette=palette, show_banner=show_banner)
        if is_file or args.json or args.csv or not is_tty:
            rc = _write_or_print(rendered, args.output_file)
            if rc != 0:
                return rc
        return 0 if results and all(r.ok for r in results) else 1

    results = ping_targets(
        args.targets,
        count=args.count,
        interval=args.interval,
        timeout=args.timeout,
        family=family,
        tcp_port=tcp_port,
        do_geo=not args.no_geo,
        provider=provider,
    )
    if args.json:
        rendered = format_ping_json(results)
    elif args.csv:
        rendered = format_ping_csv(results)
    else:
        rendered = format_ping_table(results, palette=palette, show_banner=show_banner)

    rc = _write_or_print(rendered, args.output_file)
    if rc != 0:
        return rc
    return 0 if all(r.ok for r in results) else 1


def build_dns_parser(prog: str = "ip-identifier dns") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Zero-dependency DNS client (UDP/TCP), DoH, reverse PTR, and propagation checker.",
        epilog=(
            "Examples:\n"
            f"  {prog} example.com\n"
            f"  {prog} google.com MX @1.1.1.1\n"
            f"  {prog} example.com ALL\n"
            f"  {prog} example.com --compare\n"
            f"  {prog} example.com --doh --json\n"
            f"  {prog} 8.8.8.8\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="Domain name, URL, or IP address (auto-switches to PTR).")
    parser.add_argument(
        "rtype",
        nargs="?",
        default=None,
        help=f"Record type ({', '.join(VALID_DNS_TYPES)}). Default: A (or PTR for IPs).",
    )
    parser.add_argument("-t", "--type", dest="opt_type", default=None, help="Explicit record type.")
    parser.add_argument("-s", "--server", default=None, metavar="IP", help="Custom DNS server IP.")
    parser.add_argument("--doh", action="store_true", help="Use DNS-over-HTTPS (JSON).")
    parser.add_argument("--doh-url", default=DEFAULT_DOH_URL, metavar="URL", help=f"DoH endpoint (default: {DEFAULT_DOH_URL}).")
    parser.add_argument("--compare", action="store_true", help="Compare answers across Cloudflare, Google, Quad9, and OpenDNS.")
    parser.add_argument(
        "-w",
        "--timeout",
        type=float,
        default=DEFAULT_DNS_TIMEOUT,
        metavar="SECONDS",
        help=f"Query timeout in seconds (default: {DEFAULT_DNS_TIMEOUT:g}).",
    )
    out = parser.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="Output results as JSON.")
    out.add_argument("--csv", action="store_true", help="Output records as CSV.")
    parser.add_argument("-o", "--output", dest="output_file", metavar="PATH", help="Write output to a file.")
    parser.add_argument("--no-banner", action="store_true", help="Hide ASCII banner.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def dns_main(argv: Optional[Sequence[str]] = None, prog: str = "ip-dns") -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Support dig-style `@1.1.1.1` resolver tokens anywhere in argv.
    at_server: Optional[str] = None
    filtered_argv: list[str] = []
    for token in raw_argv:
        if token.startswith("@") and len(token) > 1:
            at_server = token[1:]
        else:
            filtered_argv.append(token)

    parser = build_dns_parser(prog=prog)
    args = parser.parse_args(filtered_argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")

    rtype = (args.opt_type or args.rtype or "A").upper()
    if rtype not in VALID_DNS_TYPES:
        parser.error(f"invalid record type '{rtype}' (choose from {', '.join(VALID_DNS_TYPES)})")

    server = args.server or at_server
    is_file = bool(args.output_file)
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    use_color = False if (is_file or args.json or args.csv) else supports_color(sys.stdout, args.no_color)
    show_banner = not args.no_banner and not is_file and not args.json and not args.csv and is_tty
    palette = Palette(enabled=use_color)

    if args.compare:
        if rtype == "ALL":
            parser.error("--compare requires a single record type (e.g. A, AAAA, MX, TXT)")
        results = compare_dns(args.target, rtype=rtype, timeout=args.timeout)
        consistent = is_dns_consistent(results)
        if args.json:
            rendered = format_dns_json(results, consistent=consistent)
        elif args.csv:
            rendered = format_dns_csv(results)
        else:
            rendered = format_dns_compare_table(results, consistent=consistent, palette=palette, show_banner=show_banner)
        rc = _write_or_print(rendered, args.output_file)
        if rc != 0:
            return rc
        return 0 if any(r.error is None for r in results) else 1

    if rtype == "ALL":
        result = query_dns_all(
            args.target,
            server=server,
            timeout=args.timeout,
            use_doh=args.doh,
            doh_url=args.doh_url,
        )
    elif args.doh:
        result = query_doh(args.target, rtype=rtype, endpoint=args.doh_url, timeout=args.timeout)
    else:
        result = query_dns(args.target, rtype=rtype, server=server, timeout=args.timeout)

    if args.json:
        rendered = format_dns_json([result])
    elif args.csv:
        rendered = format_dns_csv([result])
    else:
        rendered = format_dns_table(result, palette=palette, show_banner=show_banner)

    rc = _write_or_print(rendered, args.output_file)
    if rc != 0:
        return rc
    return 0 if result.error is None else 1


def build_tls_parser(prog: str = "ip-identifier tls") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Zero-dependency TLS & X.509 certificate inspector with timing and protocol checks.",
        epilog=(
            "Examples:\n"
            f"  {prog} example.com\n"
            f"  {prog} https://github.com example.com:443\n"
            f"  {prog} example.com --protocols --json\n"
            f"  {prog} example.com --save-pem cert.pem\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("targets", nargs="+", help="One or more hosts, host:port, or HTTPS URLs.")
    parser.add_argument("-p", "--port", type=int, default=None, metavar="PORT", help="Override TLS port (default: 443).")
    parser.add_argument(
        "-w",
        "--timeout",
        type=float,
        default=DEFAULT_TLS_TIMEOUT,
        metavar="SECONDS",
        help=f"Connection timeout in seconds (default: {DEFAULT_TLS_TIMEOUT:g}).",
    )
    family_group = parser.add_mutually_exclusive_group()
    family_group.add_argument("-4", dest="ipv4_only", action="store_true", help="Force IPv4.")
    family_group.add_argument("-6", dest="ipv6_only", action="store_true", help="Force IPv6.")
    parser.add_argument(
        "--warn-days",
        type=int,
        default=DEFAULT_WARN_DAYS,
        metavar="DAYS",
        help=f"Mark certs expiring within DAYS as warning (default: {DEFAULT_WARN_DAYS}).",
    )
    parser.add_argument("--strict", action="store_true", help="Exit with code 1 if any certificate is expiring soon.")
    parser.add_argument("--protocols", action="store_true", help="Probe support for TLSv1.0, 1.1, 1.2, and 1.3.")
    parser.add_argument("--save-pem", dest="save_pem", metavar="PATH", help="Save leaf certificate in PEM format (first target).")
    parser.add_argument("--no-geo", action="store_true", help="Skip GeoIP/ASN enrichment.")
    parser.add_argument("--provider", choices=VALID_PROVIDERS, default="auto", help="GeoIP provider.")
    parser.add_argument("--https", action="store_true", help="Shortcut for --provider ipwho.")
    out = parser.add_mutually_exclusive_group()
    out.add_argument("--json", action="store_true", help="Output results as JSON.")
    out.add_argument("--csv", action="store_true", help="Output results as CSV.")
    parser.add_argument("-o", "--output", dest="output_file", metavar="PATH", help="Write output to a file.")
    parser.add_argument("--no-banner", action="store_true", help="Hide ASCII banner.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def tls_main(argv: Optional[Sequence[str]] = None, prog: str = "ip-tls") -> int:
    parser = build_tls_parser(prog=prog)
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.port is not None and not (1 <= args.port <= 65535):
        parser.error("--port must be between 1 and 65535")
    if args.warn_days < 0:
        parser.error("--warn-days cannot be negative")

    family: Optional[int] = socket.AF_INET if args.ipv4_only else (socket.AF_INET6 if args.ipv6_only else None)
    provider = "ipwho" if args.https else args.provider

    results = inspect_tls_targets(
        args.targets,
        port=args.port,
        timeout=args.timeout,
        family=family,
        warn_days=args.warn_days,
        check_protocols=args.protocols,
        include_pem=bool(args.save_pem),
        do_geo=not args.no_geo,
        provider=provider,
    )

    if args.save_pem:
        pem_data = next((r.pem for r in results if r.pem), None)
        if not pem_data:
            print("Error: No certificate PEM available to save.", file=sys.stderr)
            return 2
        try:
            Path(args.save_pem).write_text(pem_data, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing PEM file '{args.save_pem}': {exc}", file=sys.stderr)
            return 2

    is_file = bool(args.output_file)
    is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    use_color = False if (is_file or args.json or args.csv) else supports_color(sys.stdout, args.no_color)
    show_banner = not args.no_banner and not is_file and not args.json and not args.csv and is_tty
    palette = Palette(enabled=use_color)

    if args.json:
        rendered = format_tls_json(results)
    elif args.csv:
        rendered = format_tls_csv(results)
    else:
        rendered = format_tls_table(results, palette=palette, show_banner=show_banner)

    rc = _write_or_print(rendered, args.output_file)
    if rc != 0:
        return rc
    return 0 if all(r.is_ok(strict=args.strict) for r in results) else 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv:
        cmd = raw_argv[0]
        if cmd == "lookup":
            raw_argv = raw_argv[1:]
        elif cmd == "trace":
            return trace_main(raw_argv[1:], prog="nwtools trace")
        elif cmd in ("ping", "-ping", "--ping"):
            return ping_main(raw_argv[1:], prog="nwtools ping")
        elif cmd == "dns":
            return dns_main(raw_argv[1:], prog="nwtools dns")
        elif cmd == "tls":
            return tls_main(raw_argv[1:], prog="nwtools tls")
        elif cmd == "fetch":
            from .fetch.cli import main as fetch_main

            return fetch_main(raw_argv[1:], prog="nwtools fetch")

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
