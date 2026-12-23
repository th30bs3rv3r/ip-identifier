# nwtools

```text
 _   ___        _______ ___   ___  _     ____
| \ | \ \      / /_   _/ _ \ / _ \| |   / ___|
|  \| |\ \ /\ / /  | || | | | | | | |   \___ \
| |\  | \ V  V /   | || |_| | |_| | |___ ___) |
|_| \_|  \_/\_/    |_| \___/ \___/|_____|____/
```

A fast, zero-dependency, cross-platform CLI networking toolkit for **IP geolocation**, **parallel traceroute**, **multi-target ping**, **DNS/DoH queries**, **TLS certificate inspection**, and **timed HTTP/HTTPS fetching & parallel downloads**.

Runs identically on **Windows**, **Linux**, **macOS**, and **Termux** using only the Python 3.9+ standard library — no `curl`, `wget`, `jq`, `figlet`, `dig`, `openssl`, or runtime `pip` dependencies required.

![Python](https://img.shields.io/badge/python-%3E%3D3.9-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![Version](https://img.shields.io/badge/version-2.3.0-informational)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Termux-lightgrey)

## Toolkit Overview

| Command | Legacy Alias | Replaces | Key Capabilities |
| --- | --- | --- | --- |
| `nwtools [target ...]` / `nwtools lookup` | `ip-identifier` | `curl ip-api.com \| jq` | IPv4, IPv6, domain, and URL geolocation with ISP, ASN, reverse DNS, CGNAT/private classification, and proxy/hosting flags |
| `nwtools trace <target>` | `ip-trace` | `tracert` / `traceroute` / `mtr` | Parallel TTL probing (non-admin Win32 ICMP + adaptive Linux), single-call batch GeoIP/ASN, ECMP/loop/spike detection, TCP fallback, `--watch` |
| `nwtools ping <target ...>` | `ip-ping`, `-ping` | `ping` | Parallel multi-target ICMP/TCP ping, `-t` continuous mode, `-4`/`-6`, jitter, `p50`/`p95`/`p99` percentiles, RTT bar, GeoIP |
| `nwtools dns <target> [type]` | `ip-dns` | `nslookup` / `dig` | Pure-Python RFC 1035 wire client (`UDP`/`TCP` fallback), `@server`, DoH JSON, auto PTR, `ALL`, and 4-resolver `--compare` |
| `nwtools tls <target ...>` | `ip-tls` | `openssl s_client` | DNS/TCP/TLS handshake timing, protocol/cipher/ALPN, expiry countdown, wildcard SAN matching, SHA-256, `--protocols` audit, `--save-pem` |
| `nwtools fetch <url ...>` | `ip-fetch` | `curl` / `wget` | Timing waterfall, redirect chain, `gzip`/`deflate`/`zstd`, retries honoring `Retry-After`, resumable & parallel chunked downloads, `--sha256`, `--pick`, `--audit`, `--meta-json` |

## Installation

### Install as CLI commands

```bash
git clone https://github.com/th30bs3rv3r/nwtools.git
cd nwtools
python -m pip install .
```

This installs `nwtools` (plus backwards-compatible aliases `ip-identifier`, `ip-trace`, `ip-ping`, `ip-dns`, `ip-tls`, and `ip-fetch`).

> [!TIP]
> On Linux distributions with externally managed Python environments (Debian, Ubuntu, Kali), install with `pipx install .` or inside a virtual environment:
>
> ```bash
> python3 -m venv .venv
> .venv/bin/pip install .
> ```

### Run without installing

```bash
# Linux / macOS
PYTHONPATH=src python3 -m nwtools 8.8.8.8
PYTHONPATH=src python3 -m nwtools fetch https://api.github.com/zen
```

```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
python -m nwtools 8.8.8.8
python -m nwtools fetch https://api.github.com/zen
```

> [!NOTE]
> On Windows, PowerShell aliases `curl` to `Invoke-WebRequest`. Using `nwtools fetch` avoids that trap and keeps flags identical across PowerShell, CMD, bash, and zsh.

---

## Usage & Examples

### 1. IP Geolocation Lookup (`nwtools` / `nwtools lookup`)

Look up your own public IP, IPv4/IPv6 addresses, domains, or full URLs. Non-public ranges (private, loopback, link-local, multicast, reserved, and RFC 6598 CGNAT `100.64.0.0/10`) are classified offline without calling an API.

```bash
# Self lookup
nwtools
nwtools me

# IPv4, IPv6, or URL
nwtools 8.8.8.8
nwtools lookup 2001:4860:4860::8888
nwtools https://example.com/path

# Multiple targets, file input, or stdin pipe
nwtools 1.1.1.1 8.8.8.8 example.com
nwtools -f targets.txt --csv -o results.csv
echo 8.8.8.8 | nwtools -f - --json

# Force HTTPS provider (ipwho.is) and include OpenStreetMap link
nwtools --https --map 1.1.1.1
```

---

### 2. Parallel Traceroute (`nwtools trace`)

Probes TTLs and queries concurrently using native non-admin Win32 ICMP (`iphlpapi.dll` `IcmpSendEcho` / `Icmp6SendEcho2`) on Windows and an adaptive cascade on Linux (raw ICMP → unprivileged UDP `IP_RECVERR` → system `traceroute`/`tracepath`). Hop metadata is enriched with a single `POST ip-api.com/batch` call (with `ipwho.is` fallback) and strict-timeout (`1.0s`) UDP PTR lookups.

```bash
nwtools trace 8.8.8.8 --map
nwtools trace -4 example.com
nwtools trace -6 2001:4860:4860::8888
nwtools trace https://example.com --tcp-port 443
nwtools trace -m 20 -q 5 -w 1.0 --workers 16 1.1.1.1
nwtools trace --watch --count 5 --interval 0.5 1.1.1.1
nwtools trace --json 8.8.8.8 -o trace.json
```

Sample output (`nwtools trace 8.8.8.8 --no-banner`, **1.28s** vs **13.84s** for Windows `tracert`):

```text
============================================================================================================
Hop  Host / IP                           Loss% Snt   Avg   Min   Max   Jit  RTT          Network / Location
------------------------------------------------------------------------------------------------------------
  1  192.168.1.1                          0.0%   3   1.8   1.7   1.9    <1  [#---------] PRIVATE
  2  10.240.15.98                         0.0%   3   5.6   5.4   5.8    <1  [###-------] PRIVATE
  3  * * * (no reply)                   100.0%   3     -     -     -     -  [..........]
  4  125.20.204.117                       0.0%   3   6.9   4.4   8.2   1.9  [###-------] Gurugram, IN | AS9498 BBIL-AP
  5  142.250.168.238                     33.3%   3   8.7   8.7   8.7    <1  [####------] Mountain View, US | AS15169 GOOGLE | [HOSTING] | [LOSS]
  6  192.178.83.35                        0.0%   3  12.2  11.9  12.4    <1  [######----] Sterling, US | AS15169 GOOGLE | [HOSTING]
  7  142.251.76.171                       0.0%   3   9.7   8.4  12.2   1.9  [#####-----] New Haven, US | AS15169 GOOGLE | [HOSTING]
  8  dns.google (8.8.8.8)                 0.0%   3   9.7   7.5  10.8   1.6  [#####-----] Ashburn, US | AS15169 GOOGLE | [PROXY] | [HOSTING]
------------------------------------------------------------------------------------------------------------
Summary     : Reached 8.8.8.8 in 8 hop(s)  |  elapsed 1.28s
Countries   : IN -> US
Networks    : 2 ASN(s) (BBIL-AP, GOOGLE)
============================================================================================================
```

> [!NOTE]
> On Windows, raw TCP/UDP TTL-expired ICMP replies require admin rights or a packet driver, so intermediate hops use non-admin `iphlpapi.dll` ICMPv4/ICMPv6. When a destination drops ICMP, a non-admin TCP connect probe (default port `443`) runs automatically to confirm reachability and measure TCP RTT.

---

### 3. Parallel Multi-Target Ping (`nwtools ping`)

Probes multiple targets concurrently, calculates `Loss%`, `Min`/`Avg`/`Max`, jitter, and `p50`/`p95`/`p99` percentiles, auto-sizes the `IP` column for full IPv6 addresses, and falls back to TCP port `443` when no native ICMP backend is available.

```bash
nwtools ping 8.8.8.8 1.1.1.1 example.com
nwtools ping -t 8.8.8.8                  # continuous until Ctrl+C
nwtools ping -4 google.com               # resolve & ping over IPv4
nwtools ping -6 google.com               # resolve & ping over IPv6
nwtools ping example.com --tcp -p 443 -c 5
nwtools ping --json 8.8.8.8 -c 3
```

---

### 4. DNS & DoH Client (`nwtools dns`)

Pure-Python RFC 1035 wire-protocol client supporting `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `PTR`, `CAA`, `SRV`, and `ALL` over UDP (with automatic TCP fallback on truncation `TC=1` and compression-pointer loop protection). IP addresses automatically switch to reverse `PTR` lookups.

```bash
nwtools dns example.com
nwtools dns google.com MX @1.1.1.1
nwtools dns example.com ALL
nwtools dns example.com --compare        # Cloudflare, Google, Quad9, OpenDNS
nwtools dns example.com --doh --doh-url https://dns.google/resolve
nwtools dns 8.8.8.8                      # auto reverse PTR
```

---

### 5. TLS Certificate Inspector (`nwtools tls`)

Times DNS, TCP, and TLS handshakes independently; inspects protocol, cipher suite, ALPN, Subject/Issuer, SAN matching (exact and single-label wildcards), expiry countdown, self-signed status, and SHA-256 fingerprint.

```bash
nwtools tls github.com example.com
nwtools tls https://github.com:443 --protocols # audits TLSv1.0, 1.1, 1.2, 1.3
nwtools tls github.com --strict --warn-days 30
nwtools tls github.com --save-pem cert.pem
nwtools tls github.com --json
```

> [!IMPORTANT]
> When strict certificate verification fails (expired, self-signed, untrusted root CA, or hostname mismatch), `nwtools tls` exits with code `1` and runs a fallback unverified handshake purely to report the negotiated TLS version, cipher, ALPN, timings, and DER SHA-256 fingerprint.

---

### 6. HTTP/HTTPS Client & Parallel Downloader (`nwtools fetch`)

Built on stdlib `http.client` (**HTTP/1.1** over **TLS 1.2/1.3**) with smart defaults: follows redirects (stripping `Authorization`, `Proxy-Authorization`, and `Cookie` across origins and detecting loops), auto-decompresses `gzip`, `deflate`, and `zstd` (Python 3.14+), retries `429`/`5xx`/network errors with exponential backoff honoring `Retry-After`, and keeps stdout strictly pipe-friendly.

```bash
# Quick GET (auto-pretty JSON in TTY, raw body when piped)
nwtools fetch https://api.github.com/zen --timing
nwtools fetch https://httpbin.org/get -q foo=bar --info

# POST JSON with auto type coercion & field extraction (--pick)
nwtools fetch https://httpbin.org/post -j name=prince -j active=true -j score=42 --pick json.name

# Multipart file upload
nwtools fetch https://httpbin.org/post -F note=hello -F file=@photo.png

# Inspect redirect chain & grade security headers (A-F)
nwtools fetch http://github.com -I --timing
nwtools fetch https://github.com -I --audit --info

# Resumable, parallel 4-part chunked download with SHA-256 check
nwtools fetch https://example.com/archive.zip -O -c --parts 4 --sha256 <expected_hex>

# Concurrent batch fetch with full structured metadata
nwtools fetch -f urls.txt --workers 6 --meta-json
```

Sample output (`nwtools fetch https://github.com -I --audit --timing --info`):

```text
200 OK  |  HTTP/1.1  |  185.3 ms
----------------------------------------------------------------------------
Server IP : 20.207.73.82  (Pune, IN | AS8075 MICROSOFT-CORP-MSN-AS-BLOCK)
TLS       : TLSv1.3 | TLS_AES_128_GCM_SHA256 (128-bit) | ALPN: http/1.1
Cert      : github.com  |  Issuer: Sectigo Public Server Authentication CA DV E36  expires in 36d
============================================================================
Timing Waterfall
----------------------------------------------------------------------------
  DNS Lookup     [##----------------------]     19.1 ms
  TCP Connect    [####--------------------]     32.0 ms
  TLS Handshake  [#####-------------------]     41.0 ms
  TTFB (Wait)    [########----------------]     63.2 ms
  Download       [#-----------------------]      0.0 ms
  Total          [########################]    185.3 ms
============================================================================
Security Header Audit  |  Grade: B (80/100)
----------------------------------------------------------------------------
  PASS     Strict-Transport-Security    max-age=31536000; includeSubdomains; preload
  PASS     Content-Security-Policy      default-src 'none'; base-uri 'self'; chil...
  PASS     X-Content-Type-Options       nosniff
  PASS     X-Frame-Options              deny
  PASS     Referrer-Policy              origin-when-cross-origin, strict-origin-w...
  MISSING  Permissions-Policy           Restricts browser APIs
  MISSING  Cross-Origin-Opener-Policy   Isolates browsing context
  MISSING  Cross-Origin-Resource-Policy Restricts cross-origin resource embedding
============================================================================
```

> [!NOTE]
> `http.client` uses HTTP/1.1 over TLS 1.2/1.3 to stay zero-dependency. For large downloads from servers advertising `Accept-Ranges: bytes`, `nwtools fetch` automatically uses 4 concurrent HTTP Range connections (`--parts 0` default; override with `--parts N` or disable with `--parts 1`).

---

## Complete Options Reference

Run `nwtools --help` or `nwtools <command> --help` for full details.

### Lookup (`nwtools` / `nwtools lookup`)

| Flag | Description |
| --- | --- |
| `-f, --file PATH` | Read targets from a file (`#` comments ignored; `-` for stdin) |
| `--provider {auto,ip-api,ipwho}` | Geolocation provider (default: `auto` → `ip-api`, falls back to `ipwho`) |
| `--https` | Shortcut for `--provider ipwho` (HTTPS, no API key) |
| `--timeout SECONDS` | HTTP request timeout (default: `10`) |
| `--map` | Include an OpenStreetMap URL in table output |
| `--json` / `--csv` / `-o PATH` | Export results as JSON/CSV or write output to a file |
| `--no-banner` / `--no-color` | Disable ASCII banner or ANSI colors |

### Traceroute (`nwtools trace`)

| Flag | Description |
| --- | --- |
| `-m, --max-hops N` | Maximum hops to probe (default: `30`) |
| `-q, --queries N` | Probes per hop (default: `3`) |
| `-w, --timeout SECONDS` | Per-probe timeout (default: `1.5`) |
| `--workers N` | Max concurrent probes (default: `12`) |
| `-4` / `-6` | Force IPv4 or IPv6 |
| `-n, --no-dns` / `--no-geo` | Skip reverse DNS or batch GeoIP/ASN enrichment |
| `--tcp-port PORT` / `--no-tcp-check` | Force a TCP reachability check on `PORT`, or disable auto-check |
| `--watch` / `--count N` / `--interval S` | Continuous MTR-style rounds until `Ctrl+C` or `N` rounds |
| `--map` / `--json` / `--csv` / `-o PATH` | Map URL and export options |

### Ping (`nwtools ping`)

| Flag | Description |
| --- | --- |
| `-c, -n, --count N` | Number of probes per target (default: `4`) |
| `-t, --watch` | Ping continuously until `Ctrl+C` (or `-c N` rounds if specified) |
| `-i, --interval SECONDS` | Delay between probes (default: `0.5`) |
| `-w, --timeout SECONDS` | Per-probe timeout (default: `1.5`) |
| `-4` / `-6` | Force IPv4 or IPv6 |
| `--tcp` / `-p, --port PORT` | Use TCP connect probes instead of ICMP (default port: `443`) |
| `--no-geo` / `--provider` / `--https` | Control GeoIP enrichment |

### DNS (`nwtools dns`)

| Flag | Description |
| --- | --- |
| `rtype` / `-t, --type TYPE` | Record type (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `PTR`, `CAA`, `SRV`, `ALL`) |
| `-s, --server IP` / `@IP` | Custom DNS server IP |
| `--doh` / `--doh-url URL` | Query via DNS-over-HTTPS JSON (default: `https://cloudflare-dns.com/dns-query`) |
| `--compare` | Compare answers across Cloudflare, Google, Quad9, and OpenDNS |
| `-w, --timeout SECONDS` | Query timeout (default: `3`) |

### TLS (`nwtools tls`)

| Flag | Description |
| --- | --- |
| `-p, --port PORT` | Override TLS port (default: `443`) |
| `-w, --timeout SECONDS` | Connection timeout (default: `5`) |
| `-4` / `-6` | Force IPv4 or IPv6 |
| `--warn-days DAYS` | Highlight certificates expiring within `DAYS` (default: `30`) |
| `--strict` | Exit with code `1` if any certificate is expiring soon |
| `--protocols` | Probe support for `TLSv1.0`, `TLSv1.1`, `TLSv1.2`, and `TLSv1.3` |
| `--save-pem PATH` | Save the leaf certificate in PEM format |
| `--no-geo` / `--provider` / `--https` | Control GeoIP enrichment |

### HTTP Fetch (`nwtools fetch`)

| Group | Flags |
| --- | --- |
| Target & Batch | `URL ...`, `-f, --file PATH` (`-` for stdin), `--workers N` (default: `4`) |
| Request | `-X, --method`, `-I, --head`, `-H, --header K:V`, `-q, --query K=V`, `-d, --data DATA`, `-j, --json-data K=V\|JSON`, `-F, --form K=V\|K=@FILE`, `--bearer TOKEN`, `--basic USER:PASS`, `--cookie-jar PATH` |
| Download & Integrity | `-o, --output PATH`, `-O, --remote-name` (sanitizes `Content-Disposition`), `-c, --continue` (Range resume), `--parts N` (`0` = auto 4 parts ≥ 4 MiB; `1` = single stream), `--sha256 HASH` |
| Network & Retry | `-w, --timeout S` (default: `15`), `--max-redirects N` (default: `10`), `--no-redirect`, `--retries N` (default: `2`), `--retry-delay S` (default: `0.5`), `-4` / `-6`, `-k, --insecure`, `--proxy URL` (HTTP + CONNECT), `--http1.0` |
| Inspection & Output | `-i, --include`, `--timing`, `--info`, `--audit`, `--pick EXPR`, `--meta-json`, `--raw`, `--fail`, `-s, --silent`, `--no-color`, `-v, --version` |

---

## Environment Variables & Exit Codes

- **`NO_COLOR`** — Disables ANSI color output when set to any non-empty value.

| Code | Meaning |
| --- | --- |
| `0` | All lookups/probes/requests succeeded and passed checksum / `--fail` / TLS checks |
| `1` | Lookup/probe/request failed, checksum mismatch, `--pick` error, TLS verification/expiry error, or HTTP `>=400` with `--fail` |
| `2` | Invalid CLI usage or file I/O error |

## Project Structure

```text
nwtools/
├── pyproject.toml
├── src/
│   └── nwtools/
│       ├── __init__.py          # Package version (2.3.0)
│       ├── __main__.py          # `python -m nwtools` entry point
│       ├── cli.py               # Argument parsers and subcommand routing
│       ├── models.py            # Dataclasses, CSV schemas, and IP scope classification
│       ├── providers.py         # URL extraction, DNS resolution, ip-api/batch & ipwho clients
│       ├── tracer.py            # Parallel traceroute engine (Win32 ICMP / Unix / fallback)
│       ├── pinger.py            # Parallel multi-target ping and percentile math
│       ├── dns_client.py        # RFC 1035 UDP/TCP wire codec, DoH, compare & fast PTR
│       ├── tls_inspector.py     # TLS handshake timing, cert inspection & protocol audit
│       ├── formatter.py         # Table, JSON, CSV, NWTOOLS banner, and ANSI color formatters
│       └── fetch/
│           ├── __init__.py
│           ├── __main__.py      # `python -m nwtools.fetch` entry point
│           ├── cli.py           # `nwtools fetch` / `ip-fetch` CLI
│           ├── models.py        # FetchResult, timing, redirect, TLS, Geo, and audit models
│           ├── helpers.py       # URL/body builders, --pick, security audit, cookies, GeoIP
│           ├── engine.py        # Timed HTTP/1.1+TLS engine, retries, resume & parallel chunks
│           └── formatter.py     # Colors, pretty JSON, waterfall, audit table & progress bar
└── tests/
    ├── test_ip_identifier.py
    ├── test_tracer.py
    ├── test_ping.py
    ├── test_dns.py
    ├── test_tls.py
    └── test_fetch.py
```

## Development & Tests

The entire test suite runs completely offline (67 tests):

```bash
# Linux / macOS
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```
