# ip-identifier

A fast, zero-dependency, cross-platform CLI toolkit for IP geolocation, parallel traceroute, multi-target ping, DNS/DoH queries, and TLS certificate inspection.

Runs on **Windows**, **Linux**, **macOS**, and **Termux** using only the Python 3.9+ standard library — no `curl`, `jq`, `figlet`, `dig`, `openssl`, or runtime `pip` dependencies required.

![Python](https://img.shields.io/badge/python-%3E%3D3.9-blue)
![Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Termux-lightgrey)

## Overview

| Command | Aliases | Purpose |
| --- | --- | --- |
| `ip-identifier [target ...]` | — | IPv4, IPv6, domain, and URL geolocation with ISP, ASN, reverse DNS, and proxy/hosting flags |
| `ip-identifier trace <target>` | `ip-trace` | Parallel, GeoIP/ASN-enriched traceroute with anomaly detection and TCP reachability fallback |
| `ip-identifier ping <target ...>` | `-ping`, `--ping`, `ip-ping` | Parallel multi-target ICMP/TCP ping with jitter, `p50`/`p95`/`p99` percentiles, and GeoIP |
| `ip-identifier dns <target> [type]` | `ip-dns` | Pure-Python RFC 1035 DNS client (`UDP`/`TCP`), DoH, auto PTR, and multi-resolver propagation check |
| `ip-identifier tls <target ...>` | `ip-tls` | Handshake timing, protocol/cipher/ALPN audit, certificate expiry countdown, and PEM export |

All commands support structured exports (`--json`, `--csv`, `-o/--output`), banner/color toggles (`--no-banner`, `--no-color`), and `NO_COLOR`.

## Installation

### Install as CLI commands

```bash
git clone https://github.com/prince-gautam200/IP-IDENTIFIER.git
cd ip-identifier
python -m pip install .
```

This installs `ip-identifier`, `ip-trace`, `ip-ping`, `ip-dns`, and `ip-tls`.

> [!TIP]
> On Linux distributions with externally managed Python environments (such as Debian, Ubuntu, or Kali), install with `pipx install .` or inside a virtual environment (`python3 -m venv .venv && .venv/bin/pip install .`).

### Run without installing

```bash
# Linux / macOS
PYTHONPATH=src python3 -m ip_identifier 8.8.8.8
```

```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
python -m ip_identifier 8.8.8.8
```

## Quick Start

### IP Geolocation Lookup

Look up your own public IP, IPv4/IPv6 addresses, domains, or full URLs. Private, loopback, link-local, multicast, reserved, and CGNAT (`100.64.0.0/10`) addresses are classified offline without making API calls.

```bash
# Self lookup
ip-identifier
ip-identifier me

# IPv4, IPv6, or URL
ip-identifier 8.8.8.8
ip-identifier 2001:4860:4860::8888
ip-identifier https://example.com/path

# Batch lookup from file or stdin
ip-identifier -f targets.txt --csv -o results.csv
echo 8.8.8.8 | ip-identifier -f - --json

# Force HTTPS provider (ipwho.is) and include OpenStreetMap link
ip-identifier --https --map 1.1.1.1
```

### Parallel Traceroute (`trace` / `ip-trace`)

Probes TTLs and queries concurrently using native non-admin Win32 ICMP (`iphlpapi.dll`) on Windows and an adaptive backend cascade on Linux (raw ICMP → unprivileged UDP `IP_RECVERR` → system `traceroute`/`tracepath` fallback). Hop metadata is enriched in a single `POST ip-api.com/batch` call (with `ipwho.is` fallback) and strict-timeout (`1.0s`) UDP PTR lookups.

```bash
ip-trace 8.8.8.8 --map
ip-trace -6 2001:4860:4860::8888
ip-trace https://example.com --tcp-port 443
ip-trace --watch --count 5 --interval 0.5 1.1.1.1
ip-trace --json 8.8.8.8 -o trace.json
```

Sample output (`ip-identifier trace 8.8.8.8 --no-banner`, **1.28s** vs **13.84s** for Windows `tracert`):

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
> On Windows, raw TCP/UDP TTL-expired ICMP replies require admin rights or a packet driver, so intermediate hops use native non-admin `iphlpapi.dll` ICMPv4/ICMPv6. If the destination blocks ICMP, a non-admin TCP connect probe (default port `443`) runs automatically to confirm reachability and measure TCP RTT.

### Parallel Ping (`ping` / `-ping` / `ip-ping`)

```bash
ip-ping 8.8.8.8 1.1.1.1 example.com
ip-identifier -ping -t 8.8.8.8            # continuous ping until Ctrl+C
ip-identifier -ping -4 google.com         # resolve and ping over IPv4
ip-identifier -ping -6 google.com         # resolve and ping over IPv6
ip-ping example.com --tcp --port 443 -c 5 # TCP connect ping
ip-ping --json 8.8.8.8 -c 3
```

### DNS & DoH Client (`dns` / `ip-dns`)

Supports `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `PTR`, `CAA`, `SRV`, and `ALL` over UDP (with automatic TCP fallback when responses are truncated). IP addresses automatically switch to reverse `PTR` lookups.

```bash
ip-dns example.com
ip-dns google.com MX @1.1.1.1
ip-dns example.com ALL
ip-dns example.com --compare              # Cloudflare, Google, Quad9, OpenDNS
ip-dns example.com --doh --doh-url https://dns.google/resolve
ip-dns 8.8.8.8                            # auto PTR lookup
```

### TLS Certificate Inspector (`tls` / `ip-tls`)

Measures DNS, TCP, and TLS handshake timings independently; inspects protocol, cipher suite, ALPN, Subject/Issuer, SAN matching (including single-label wildcards), expiry countdown, self-signed status, and SHA-256 fingerprint.

```bash
ip-tls github.com example.com
ip-tls https://github.com:443 --protocols # audits TLSv1.0, 1.1, 1.2, 1.3
ip-tls github.com --strict --warn-days 30
ip-tls github.com --save-pem cert.pem
ip-tls github.com --json
```

> [!IMPORTANT]
> When strict certificate verification fails (expired, self-signed, untrusted root CA, or hostname mismatch), `tls` exits with code `1` and performs a fallback handshake solely to report the negotiated TLS version, cipher, ALPN, timings, and DER SHA-256 fingerprint.

## Command Options

Run `ip-identifier --help` or `ip-identifier <command> --help` for full details.

### Lookup (`ip-identifier`)

| Flag | Description |
| --- | --- |
| `-f, --file PATH` | Read targets from a file (`#` comments ignored; `-` for stdin) |
| `--provider {auto,ip-api,ipwho}` | Geolocation provider (default: `auto` → `ip-api`, falls back to `ipwho`) |
| `--https` | Shortcut for `--provider ipwho` (HTTPS, no API key) |
| `--timeout SECONDS` | HTTP request timeout (default: `10`) |
| `--map` | Include an OpenStreetMap URL in table output |
| `--json` / `--csv` / `-o PATH` | Export results as JSON/CSV or write output to a file |
| `--no-banner` / `--no-color` | Disable ASCII banner or ANSI colors |

### Traceroute (`trace` / `ip-trace`)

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

### Ping (`ping` / `-ping` / `ip-ping`)

| Flag | Description |
| --- | --- |
| `-c, -n, --count N` | Number of probes per target (default: `4`) |
| `-t, --watch` | Ping continuously until `Ctrl+C` (or `-c N` rounds if specified) |
| `-i, --interval SECONDS` | Delay between probes (default: `0.5`) |
| `-w, --timeout SECONDS` | Per-probe timeout (default: `1.5`) |
| `-4` / `-6` | Force IPv4 or IPv6 |
| `--tcp` / `-p, --port PORT` | Use TCP connect probes instead of ICMP (default port: `443`) |
| `--no-geo` / `--provider` / `--https` | Control GeoIP enrichment |

### DNS (`dns` / `ip-dns`)

| Flag | Description |
| --- | --- |
| `rtype` / `-t, --type TYPE` | Record type (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `PTR`, `CAA`, `SRV`, `ALL`) |
| `-s, --server IP` / `@IP` | Custom DNS server IP |
| `--doh` / `--doh-url URL` | Query via DNS-over-HTTPS JSON (default: `https://cloudflare-dns.com/dns-query`) |
| `--compare` | Compare answers across Cloudflare, Google, Quad9, and OpenDNS |
| `-w, --timeout SECONDS` | Query timeout (default: `3`) |

### TLS (`tls` / `ip-tls`)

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

## Environment Variables & Exit Codes

- **`NO_COLOR`** — Disables ANSI color output when set to any non-empty value.

| Code | Meaning |
| --- | --- |
| `0` | All lookups/probes succeeded (or valid/non-strict TLS certificate) |
| `1` | One or more lookups/probes failed, or TLS verification/expiry error |
| `2` | Invalid CLI usage or file I/O error |

## Project Structure

```text
ip-identifier/
├── pyproject.toml
├── src/ip_identifier/
│   ├── __init__.py          # Package version (2.2.0)
│   ├── __main__.py          # `python -m ip_identifier` entry point
│   ├── cli.py               # Argument parsers and subcommand routing
│   ├── models.py            # Dataclasses, CSV schemas, and IP scope classification
│   ├── providers.py         # URL extraction, DNS resolution, ip-api/batch & ipwho clients
│   ├── tracer.py            # Parallel traceroute engine (Win32 ICMP / Unix / fallback)
│   ├── pinger.py            # Parallel multi-target ping and percentile math
│   ├── dns_client.py        # RFC 1035 UDP/TCP wire codec, DoH, compare & fast PTR
│   ├── tls_inspector.py     # TLS handshake timing, cert inspection & protocol audit
│   └── formatter.py         # Table, JSON, CSV, banner, and ANSI color formatters
└── tests/
    ├── test_ip_identifier.py
    ├── test_tracer.py
    ├── test_ping.py
    ├── test_dns.py
    └── test_tls.py
```

## Development & Tests

The test suite runs completely offline (54 tests):

```bash
# Linux / macOS
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

```powershell
# Windows (PowerShell)
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```
