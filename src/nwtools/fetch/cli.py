"""Command-line interface for ip-fetch."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import sys
from typing import Optional, Sequence

from . import __version__
from .engine import (
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_RETRIES,
    DEFAULT_RETRY_DELAY,
    DEFAULT_TIMEOUT,
    fetch_targets,
)
from .formatter import (
    Palette,
    ProgressPrinter,
    format_diagnostics,
    format_headers_block,
    format_meta_json,
    format_pretty_json,
    supports_color,
)
from .helpers import CookieStore


def build_parser(prog: str = "nwtools fetch") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        usage=f"{prog} [OPTIONS] URL [URL ...]",
        description=(
            "Zero-dependency, cross-platform HTTP/HTTPS client and parallel downloader.\n"
            "Follows redirects, auto-decompresses responses, times every phase, resumes\n"
            "and parallelizes large downloads, verifies SHA-256 checksums, and audits\n"
            "security headers identically on Windows, Linux, macOS, and Termux."
        ),
        epilog=(
            "Examples:\n"
            f"  {prog} https://api.github.com/zen\n"
            f"  {prog} https://httpbin.org/get -q foo=bar --timing --info\n"
            f"  {prog} https://httpbin.org/post -j name=prince -j active=true --pick json.name\n"
            f"  {prog} https://example.com -I --audit\n"
            f"  {prog} http://github.com -I --timing\n"
            f"  {prog} https://example.com/archive.zip -O -c --parts 4 --sha256 <hash>\n"
            f"  {prog} -f urls.txt --workers 6 --meta-json\n"
            "\n"
            "Environment Variables:\n"
            "  NO_COLOR    Disable ANSI colors when set to any non-empty value\n"
            "\n"
            "Exit Codes:\n"
            "  0  Request(s) completed and passed checksum/--fail checks\n"
            "  1  Network/build error, checksum mismatch, --pick error, or HTTP >=400 with --fail\n"
            "  2  Invalid CLI usage or file I/O error\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    target_group = parser.add_argument_group("Target & Batch Options")
    target_group.add_argument("urls", nargs="*", help="One or more URLs (scheme defaults to https; localhost/LAN defaults to http).")
    target_group.add_argument("-f", "--file", dest="input_file", metavar="PATH", help="Read URLs from a file (# comments ignored; '-' for stdin).")
    target_group.add_argument("--workers", type=int, default=4, metavar="N", help="Max concurrent URLs in batch mode (default: 4).")

    req_group = parser.add_argument_group("Request Options")
    req_group.add_argument("-X", "--method", default=None, metavar="METHOD", help="HTTP method (default: GET, or POST when body flags are given).")
    req_group.add_argument("-I", "--head", action="store_true", help="Send a HEAD request and show response headers.")
    req_group.add_argument("-H", "--header", dest="headers", action="append", default=[], metavar="K:V", help="Add custom header (repeatable).")
    req_group.add_argument("-q", "--query", dest="query_params", action="append", default=[], metavar="K=V", help="Append URL query parameter (repeatable).")
    req_group.add_argument("-d", "--data", default=None, metavar="DATA", help="Raw request body string, @file, or '-' for stdin.")
    req_group.add_argument("-j", "--json-data", dest="json_items", action="append", default=[], metavar="K=V|JSON", help="JSON body field (key=val, auto-typed) or full JSON / @file.")
    req_group.add_argument("-F", "--form", dest="form_items", action="append", default=[], metavar="K=V|K=@FILE", help="Multipart form field or file upload (repeatable).")
    req_group.add_argument("--bearer", default=None, metavar="TOKEN", help="Send Authorization: Bearer <TOKEN>.")
    req_group.add_argument("--basic", default=None, metavar="USER:PASS", help="Send HTTP Basic authentication.")
    req_group.add_argument("--cookie-jar", dest="cookie_jar", default=None, metavar="PATH", help="Load/save cookies in Mozilla cookie-jar format.")

    dl_group = parser.add_argument_group("Download & Integrity Options")
    dl_group.add_argument("-o", "--output", dest="output_path", default=None, metavar="PATH", help="Save response body to PATH (single URL).")
    dl_group.add_argument("-O", "--remote-name", action="store_true", help="Save using Content-Disposition or URL filename.")
    dl_group.add_argument("-c", "--continue", dest="resume", action="store_true", help="Resume a partial download using HTTP Range.")
    dl_group.add_argument("--parts", type=int, default=0, metavar="N", help="Parallel Range download parts (default: 0 = auto 4 parts for >=4 MiB; 1 = disable).")
    dl_group.add_argument("--sha256", dest="expected_sha256", default=None, metavar="HASH", help="Verify downloaded/response body SHA-256 hex digest.")

    net_group = parser.add_argument_group("Network, Retry & Redirect Options")
    net_group.add_argument("-w", "--timeout", type=float, default=DEFAULT_TIMEOUT, metavar="SECONDS", help=f"Socket timeout in seconds (default: {DEFAULT_TIMEOUT:g}).")
    net_group.add_argument("--max-redirects", type=int, default=DEFAULT_MAX_REDIRECTS, metavar="N", help=f"Max redirect hops (default: {DEFAULT_MAX_REDIRECTS}).")
    net_group.add_argument("--no-redirect", action="store_true", help="Do not follow HTTP redirects.")
    net_group.add_argument("--retries", type=int, default=DEFAULT_RETRIES, metavar="N", help=f"Retries on transient errors/429/5xx (default: {DEFAULT_RETRIES}).")
    net_group.add_argument("--retry-delay", type=float, default=DEFAULT_RETRY_DELAY, metavar="SECONDS", help=f"Base retry backoff delay in seconds (default: {DEFAULT_RETRY_DELAY:g}).")
    fam = net_group.add_mutually_exclusive_group()
    fam.add_argument("-4", dest="ipv4_only", action="store_true", help="Force IPv4.")
    fam.add_argument("-6", dest="ipv6_only", action="store_true", help="Force IPv6.")
    net_group.add_argument("-k", "--insecure", action="store_true", help="Skip TLS certificate verification.")
    net_group.add_argument("--proxy", default=None, metavar="URL", help="HTTP proxy URL (supports HTTPS CONNECT tunneling).")
    net_group.add_argument("--http1.0", dest="http10", action="store_true", help="Use HTTP/1.0.")

    out_group = parser.add_argument_group("Inspection & Output Options")
    out_group.add_argument("-i", "--include", action="store_true", help="Include response status line and headers.")
    out_group.add_argument("--timing", action="store_true", help="Show DNS/TCP/TLS/TTFB/Download waterfall timing.")
    out_group.add_argument("--info", action="store_true", help="Show server IP, GeoIP/ASN, and TLS cert summary.")
    out_group.add_argument("--audit", action="store_true", help="Audit response security headers and assign grade A-F.")
    out_group.add_argument("--pick", dest="pick_expr", default=None, metavar="EXPR", help="Extract a JSON field (e.g. 'data.items[0].name').")
    out_group.add_argument("--meta-json", action="store_true", help="Emit full metadata (timing, headers, redirects, audit, TLS) as JSON.")
    out_group.add_argument("--raw", action="store_true", help="Disable automatic JSON pretty-printing on stdout.")
    out_group.add_argument("--fail", action="store_true", help="Exit with code 1 on HTTP status >= 400.")
    out_group.add_argument("-s", "--silent", action="store_true", help="Hide progress bar and compact summary on stderr.")
    out_group.add_argument("--no-color", action="store_true", help="Disable ANSI colors (also respects NO_COLOR).")
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _load_urls(positional: Sequence[str], input_file: Optional[str]) -> list[str]:
    urls = [u.strip() for u in positional if u.strip()]
    if input_file:
        if input_file == "-":
            lines = sys.stdin.read().splitlines()
        else:
            path = Path(input_file)
            if not path.is_file():
                raise OSError(f"URL file not found: {input_file}")
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                urls.append(stripped)
    return urls


def main(argv: Optional[Sequence[str]] = None, prog: str = "nwtools fetch") -> int:
    parser = build_parser(prog=prog)
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    if args.parts < 0:
        parser.error("--parts cannot be negative")
    if args.retries < 0:
        parser.error("--retries cannot be negative")
    if args.max_redirects < 0:
        parser.error("--max-redirects cannot be negative")

    try:
        urls = _load_urls(args.urls, args.input_file)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not urls:
        parser.error("please provide at least one URL (or use -f PATH)")
    if args.output_path and len(urls) > 1:
        parser.error("--output cannot be used with multiple URLs; use -O/--remote-name instead")

    method = "HEAD" if args.head else args.method
    family: Optional[int] = socket.AF_INET if args.ipv4_only else (socket.AF_INET6 if args.ipv6_only else None)
    cookie_store = CookieStore(args.cookie_jar) if args.cookie_jar else None

    stdout_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
    out_palette = Palette(enabled=supports_color(sys.stdout, args.no_color))
    err_palette = Palette(enabled=supports_color(sys.stderr, args.no_color))

    show_progress = (
        not args.silent
        and not args.meta_json
        and len(urls) == 1
        and (bool(args.output_path) or args.remote_name)
    )
    printer = ProgressPrinter(stream=sys.stderr, enabled=show_progress)

    results = fetch_targets(
        urls,
        workers=args.workers,
        method=method,
        headers=args.headers,
        query_params=args.query_params,
        data=args.data,
        json_items=args.json_items,
        form_items=args.form_items,
        bearer=args.bearer,
        basic=args.basic,
        cookie_store=cookie_store,
        output_path=args.output_path,
        remote_name=args.remote_name,
        resume=args.resume,
        parts=args.parts,
        expected_sha256=args.expected_sha256,
        follow_redirects=not args.no_redirect,
        max_redirects=args.max_redirects,
        retries=args.retries,
        retry_delay=args.retry_delay,
        timeout=args.timeout,
        family=family,
        insecure=args.insecure,
        proxy=args.proxy,
        http10=args.http10,
        do_audit=args.audit,
        do_info=args.info,
        pick_expr=args.pick_expr,
        progress=printer.update if show_progress else None,
    )
    printer.finish()

    if cookie_store is not None:
        cookie_store.save()

    if args.meta_json:
        sys.stdout.write(format_meta_json(results))
        return 0 if all(r.is_ok(fail_on_http_error=args.fail) for r in results) else 1

    is_download = bool(args.output_path) or args.remote_name
    for res in results:
        if args.pick_expr and res.has_picked:
            val = res.picked_value
            if isinstance(val, (dict, list)):
                text = json.dumps(val, indent=2, ensure_ascii=False)
                if stdout_tty and not args.raw:
                    sys.stdout.write(format_pretty_json(text.encode("utf-8"), out_palette) or (text + "\n"))
                else:
                    sys.stdout.write(text + "\n")
            else:
                sys.stdout.write(f"{val}\n")
        elif (args.include or args.head) and res.error is None:
            sys.stdout.write(format_headers_block(res, out_palette))
            if not args.head and not is_download and res.body_bytes:
                sys.stdout.write("\n")
                _emit_body(res.body_bytes, stdout_tty and not args.raw, out_palette)
        elif not args.head and not is_download and res.error is None and res.body_bytes:
            # In multi-URL non-download mode, keep separation clear when TTY.
            if len(results) > 1 and stdout_tty:
                sys.stdout.write(out_palette.bold(f"==> {res.final_url or res.url} <==\n"))
            _emit_body(res.body_bytes, stdout_tty and not args.raw, out_palette)

        # Diagnostics go to stderr so stdout stays pipe-friendly like curl -s.
        has_diag_flag = args.timing or args.info or args.audit
        if (not args.silent) or res.error or res.checksum_ok is False or has_diag_flag:
            show_any = has_diag_flag or is_download or args.head or res.error is not None or res.checksum_ok is False or (stdout_tty and not args.silent and not args.pick_expr)
            if show_any:
                sys.stderr.write(
                    format_diagnostics(
                        res,
                        palette=err_palette,
                        show_timing=args.timing,
                        show_info=args.info,
                        show_audit=args.audit,
                    )
                )

    return 0 if all(r.is_ok(fail_on_http_error=args.fail) for r in results) else 1


def _emit_body(body_bytes: bytes, pretty_json: bool, palette: Palette) -> None:
    if pretty_json:
        pretty = format_pretty_json(body_bytes, palette)
        if pretty is not None:
            sys.stdout.write(pretty)
            return
    if hasattr(sys.stdout, "buffer"):
        sys.stdout.buffer.write(body_bytes)
        sys.stdout.buffer.flush()
    else:
        sys.stdout.write(body_bytes.decode("utf-8", errors="replace"))
        sys.stdout.flush()
