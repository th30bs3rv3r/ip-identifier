# ip-identifier

A fast, zero-dependency, cross-platform CLI tool for IPv4/IPv6 geolocation, network recon, and **parallel traceroute** on **Windows**, **Linux**, **macOS**, and **Termux**.

Built in pure Python (standard library only) — no `curl`, `jq`, `figlet`, or runtime `pip` dependencies required.

## Features

### IP Geolocation Lookup (`ip-identifier`)
- **Cross-platform**: Runs identically on Windows (PowerShell / CMD) and Linux (bash / zsh / Termux)
- **Zero runtime dependencies**: Python 3.9+ standard library only
- **IPv4, IPv6, domain, and URL lookup**: Extracts hostnames from URLs and resolves automatically
- **Self lookup**: Run `ip-identifier` with no arguments (or `ip-identifier me`) to inspect your own public IP
- **Detailed output**: Country, continent, region, city, district, ZIP, latitude & longitude, timezone & UTC offset, currency, ISP, organization, AS number/name, reverse DNS, and mobile / proxy / hosting indicators
- **Offline IP classification**: Identifies loopback, private, CGNAT (RFC 6598), link-local, multicast, and reserved addresses
- **Batch & export**: Multiple targets, `-f targets.txt`, stdin (`-f -`), `--json`, `--csv`, `--map`, `-o/--output`
- **HTTPS fallback**: `ip-api` (`http://ip-api.com`), `ipwho` (`https://ipwho.is`), and `auto` fallback

### Next-Gen Parallel Traceroute (`ip-identifier trace` / `ip-trace`)
Replaces and outperforms default Windows `tracert` and Linux `traceroute`:
- **Parallel probing**: Probes TTLs and queries concurrently — finishes in a fraction of the time `tracert` takes on silent hops
- **Non-admin native Windows ICMP**: Uses Win32 `iphlpapi.dll` (`IcmpSendEcho` / `Icmp6SendEcho2`) directly for IPv4 & IPv6 without Administrator privileges
- **Adaptive Linux backend**: Automatically picks raw ICMP → unprivileged UDP `IP_RECVERR` → system `traceroute`/`tracepath` fallback
- **Batch GeoIP/ASN enrichment**: Single `POST http://ip-api.com/batch` request (with `ipwho.is` fallback) shows location, ASN, ISP, and proxy/hosting flags per hop
- **Diagnostics & anomaly detection**: Loss%, Min/Avg/Max, Jitter, visual RTT bar, **ECMP multi-path detection**, **routing loop alerts**, and **bottleneck spike detection**
- **TCP reachability fallback**: When ICMP is blocked at the destination firewall, automatically verifies reachability & RTT over TCP (default port `443`)
- **MTR-style watch mode**: `--watch` (with optional `--count N` and `--interval S`) accumulates live stats across rounds
- **Structured exports**: `--json`, `--csv`, `-o/--output`, and `--map`

## Installation

### Option 1: Install as CLI commands (recommended)

```bash
git clone https://github.com/th30bs3rv3r/ip-identifier.git
cd ip-identifier
python -m pip install .
```

This installs both `ip-identifier` and `ip-trace`.

> On Linux systems with externally-managed Python environments (e.g., Kali, Debian, Ubuntu), prefer `pipx install .` or a virtual environment (`python3 -m venv .venv && .venv/bin/pip install .`).

### Option 2: Run directly without installing

**Linux / macOS:**
```bash
PYTHONPATH=src python3 -m ip_identifier 8.8.8.8
PYTHONPATH=src python3 -m ip_identifier trace 8.8.8.8
```

**Windows (PowerShell):**
```powershell
$env:PYTHONPATH = "src"
python -m ip_identifier 8.8.8.8
python -m ip_identifier trace 8.8.8.8
```

## Usage

### Geolocation Lookup

```bash
# Look up your own public IP
ip-identifier
ip-identifier me

# Look up IPv4, IPv6, domain, or URL
ip-identifier 8.8.8.8
ip-identifier 2001:4860:4860::8888
ip-identifier https://example.com/path

# Multiple targets / file / stdin
ip-identifier 1.1.1.1 8.8.8.8 example.com
ip-identifier -f targets.txt
echo 8.8.8.8 | ip-identifier -f -

# HTTPS provider, JSON/CSV export, map URL
ip-identifier --https 8.8.8.8
ip-identifier --json 8.8.8.8
ip-identifier --csv 1.1.1.1 8.8.8.8 -o results.csv
ip-identifier --map 8.8.8.8
```

### Traceroute

```bash
# Parallel GeoIP-enriched traceroute
ip-identifier trace 8.8.8.8 --map
ip-trace https://example.com

# Force IPv4 or IPv6
ip-trace -4 example.com
ip-trace -6 2001:4860:4860::8888

# Tune speed & probes
ip-trace -m 20 -q 5 -w 1.0 --workers 16 1.1.1.1

# Skip rDNS or GeoIP for raw speed
ip-trace -n --no-geo 8.8.8.8

# Explicit TCP reachability check port
ip-trace --tcp-port 443 example.com

# Continuous MTR-style monitoring
ip-trace --watch --count 5 --interval 0.5 1.1.1.1

# Export trace as JSON or CSV
ip-trace --json 8.8.8.8 -o trace.json
ip-trace --csv 8.8.8.8 -o trace.csv
```

### Lookup Options

| Flag | Description |
| --- | --- |
| `-f, --file PATH` | Read targets from a file (use `-` for stdin) |
| `--provider {auto,ip-api,ipwho}` | Geolocation provider (default: `auto`) |
| `--https` | Shortcut for `--provider ipwho` (HTTPS, no API key) |
| `--json` / `--csv` | Machine-readable output |
| `-o, --output PATH` | Write output to a file instead of stdout |
| `--map` | Include an OpenStreetMap URL in table output |
| `--timeout SECONDS` | Request timeout in seconds (default: `10`) |
| `--no-banner` / `--no-color` | Disable ASCII banner / ANSI colors (`NO_COLOR` respected) |
| `-v, --version` | Show version and exit |

### Trace Options

| Flag | Description |
| --- | --- |
| `-m, --max-hops N` | Maximum hops to probe (default: `30`) |
| `-q, --queries N` | Probes per hop (default: `3`) |
| `-w, --timeout SECONDS` | Per-probe timeout in seconds (default: `1.5`) |
| `--workers N` | Max concurrent probes (default: `12`) |
| `-n, --no-dns` | Skip reverse DNS lookups |
| `--no-geo` | Skip batch GeoIP/ASN enrichment |
| `-4` / `-6` | Force IPv4 or IPv6 |
| `--provider {auto,ip-api,ipwho}` / `--https` | GeoIP enrichment provider |
| `--tcp-port PORT` | Run TCP reachability check on `PORT` |
| `--no-tcp-check` | Disable automatic TCP reachability fallback |
| `--watch` / `--count N` / `--interval S` | Continuous MTR-style monitoring |
| `--json` / `--csv` / `-o PATH` / `--map` | Export & map options |

## Development & Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

On Windows PowerShell:
```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
