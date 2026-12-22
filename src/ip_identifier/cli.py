"""Command-line interface for ip-identifier."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
from typing import Optional, Sequence, TextIO

from . import __version__
from .formatter import Palette, format_csv, format_json, format_tables, supports_color
from .models import IPResult
from .providers import DEFAULT_TIMEOUT, VALID_PROVIDERS, lookup_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ip-identifier",
        description=(
            "Cross-platform IPv4/IPv6 geolocation and network information tool. "
            "Run with no targets (or 'me') to inspect your own public IP."
        ),
        epilog=(
            "Examples:\n"
            "  ip-identifier 8.8.8.8\n"
            "  ip-identifier 2001:4860:4860::8888 example.com\n"
            "  ip-identifier --https --map 1.1.1.1\n"
            "  ip-identifier -f targets.txt --csv -o results.csv\n"
            "  echo 8.8.8.8 | ip-identifier -f - --json\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="IP address(es), domain name(s), or 'me' for self-lookup.",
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


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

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
