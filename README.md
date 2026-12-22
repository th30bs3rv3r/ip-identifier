# ip-identifier

A fast, zero-dependency, cross-platform CLI tool for IPv4/IPv6 geolocation and network information gathering on **Windows**, **Linux**, **macOS**, and **Termux**.

Rebuilt in pure Python (standard library only) — no `curl`, `jq`, `figlet`, or `pip` runtime dependencies required.

## Features

- **Cross-platform**: Runs identically on Windows (PowerShell / CMD) and Linux (bash / zsh / Termux)
- **Zero runtime dependencies**: Uses only the Python 3.9+ standard library
- **IPv4, IPv6, and domain lookup**: Automatically resolves hostnames before querying
- **Self lookup**: Run `ip-identifier` with no arguments (or `ip-identifier me`) to inspect your own public IP
- **Detailed output**: Country, continent, region, city, district, ZIP, latitude & longitude (properly labeled), timezone & UTC offset, currency, ISP, organization, AS number/name, reverse DNS, and mobile / proxy / hosting indicators
- **Local/private IP detection**: Identifies loopback, private, link-local, multicast, and reserved addresses offline
- **Batch lookups**: Pass multiple targets, read from a file (`-f targets.txt`), or pipe via stdin (`-f -`)
- **Multiple providers**: Supports `ip-api` (`http://ip-api.com`), `ipwho` (`https://ipwho.is` — encrypted HTTPS), and `auto` fallback (default)
- **Export formats**: Human-readable table (with optional color & banner), `--json`, `--csv`, and `-o/--output` file saving
- **Map link**: `--map` adds a clickable OpenStreetMap URL for the coordinates

## Installation

### Option 1: Install as a CLI command (recommended)

```bash
git clone https://github.com/th30bs3rv3r/ip-identifier.git
cd ip-identifier
python -m pip install .
```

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

## Usage

```bash
# Look up your own public IP
ip-identifier
ip-identifier me

# Look up an IPv4 or IPv6 address
ip-identifier 8.8.8.8
ip-identifier 2001:4860:4860::8888

# Look up a domain name
ip-identifier example.com

# Look up multiple targets at once
ip-identifier 1.1.1.1 8.8.8.8 example.com

# Read targets from a file (one per line, # comments ignored)
ip-identifier -f targets.txt

# Pipe targets from stdin
echo 8.8.8.8 | ip-identifier -f -

# Force HTTPS provider (ipwho.is)
ip-identifier --https 8.8.8.8

# Output JSON or CSV
ip-identifier --json 8.8.8.8
ip-identifier --csv 1.1.1.1 8.8.8.8 -o results.csv

# Include OpenStreetMap link
ip-identifier --map 8.8.8.8

# Disable banner or colors
ip-identifier --no-banner --no-color 8.8.8.8
```

### Options

| Flag | Description |
| --- | --- |
| `-f, --file PATH` | Read targets from a file (use `-` for stdin) |
| `--provider {auto,ip-api,ipwho}` | Geolocation provider (default: `auto`, tries `ip-api` then `ipwho`) |
| `--https` | Shortcut for `--provider ipwho` (HTTPS without an API key) |
| `--json` | Print results as JSON |
| `--csv` | Print results as CSV |
| `-o, --output PATH` | Write output to a file instead of stdout |
| `--map` | Include an OpenStreetMap URL in table output |
| `--timeout SECONDS` | Request timeout in seconds (default: `10`) |
| `--no-banner` | Hide the ASCII banner |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `-v, --version` | Show version and exit |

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
