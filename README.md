# ip-identifier

A fast, zero-dependency, cross-platform CLI toolkit for IP geolocation, **parallel traceroute**, **multi-target ping**, **DNS / DoH**, and **TLS certificate inspection** on **Windows**, **Linux**, **macOS**, and **Termux**.

Built in pure Python (standard library only) — no `curl`, `jq`, `figlet`, `dig`, `openssl`, or runtime `pip` dependencies required.

## Included Tools & Commands

| Command | Alias | Description |
| --- | --- | --- |
| `ip-identifier <target>` | — | IPv4/IPv6/domain/URL geolocation, ISP, ASN, reverse DNS, proxy/hosting flags |
| `ip-identifier trace <target>` | `ip-trace` | Parallel traceroute (non-admin Win32 ICMP, adaptive Linux, GeoIP/ASN, ECMP/loop/spike detection, TCP check, `--watch`) |
| `ip-identifier ping <targets...>` | `ip-ping` | Parallel multi-target ICMP/TCP ping with loss%, jitter, `p50`/`p95`/`p99`, RTT bars, and GeoIP |
| `ip-identifier dns <target> [type]` | `ip-dns` | Pure-Python DNS client (`A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, `PTR`, `CAA`, `SRV`, `ALL`), `@server`, DoH, and `--compare` |
| `ip-identifier tls <targets...>` | `ip-tls` | TLS handshake timing, protocol/cipher/ALPN, cert expiry countdown, SAN/SHA-256, `--protocols` audit, and `--save-pem` |

## Installation

### Option 1: Install as CLI commands (recommended)

```bash
git clone <your-repo-url>
cd ip-identifier
python -m pip install .
```

This installs `ip-identifier`, `ip-trace`, `ip-ping`, `ip-dns`, and `ip-tls`.

> On Linux systems with externally-managed Python environments (e.g., Kali, Debian, Ubuntu), prefer `pipx install .` or a virtual environment (`python3 -m venv .venv && .venv/bin/pip install .`).

### Option 2: Run directly without installing

**Linux / macOS:**
```bash
PYTHONPATH=src python3 -m ip_identifier 8.8.8.8
```

**Windows (PowerShell):**
```powershell
$env:PYTHONPATH = "src"
python -m ip_identifier 8.8.8.8
```

## Usage Examples

### Geolocation Lookup
```bash
ip-identifier                           # self lookup
ip-identifier 8.8.8.8 2001:4860:4860::8888
ip-identifier https://example.com/path
ip-identifier --https --map 1.1.1.1
ip-identifier -f targets.txt --csv -o results.csv
```

### Traceroute (`trace` / `ip-trace`)
```bash
ip-trace 8.8.8.8 --map
ip-trace -6 2001:4860:4860::8888
ip-trace https://example.com --tcp-port 443
ip-trace --watch --count 5 --interval 0.5 1.1.1.1
ip-trace --json 8.8.8.8 -o trace.json
```

### Ping (`ping` / `-ping` / `ip-ping`)
```bash
ip-ping 8.8.8.8 1.1.1.1 example.com
ip-identifier -ping -t 8.8.8.8          # ping until Ctrl+C
ip-identifier -ping -4 google.com       # resolve & ping over IPv4
ip-identifier -ping -6 google.com       # resolve & ping over IPv6
ip-ping example.com --tcp --port 443 -c 5
ip-ping -t --interval 1.0 1.1.1.1
ip-ping --json 8.8.8.8 -c 3
```

### DNS (`dns` / `ip-dns`)
```bash
ip-dns example.com
ip-dns google.com MX @1.1.1.1
ip-dns example.com ALL
ip-dns example.com --compare
ip-dns example.com --doh --json
ip-dns 8.8.8.8                          # auto PTR lookup
```

### TLS Inspector (`tls` / `ip-tls`)
```bash
ip-tls example.com github.com
ip-tls https://example.com:443 --protocols
ip-tls example.com --strict --warn-days 30
ip-tls example.com --save-pem cert.pem
ip-tls example.com --json
```

All commands support `--json`, `--csv`, `-o/--output PATH`, `--no-banner`, `--no-color` (and `NO_COLOR`), and `-v/--version`.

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
