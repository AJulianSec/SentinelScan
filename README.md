# SentinelScan

🌐 **English** · [Español](README.es.md)

<p align="center">
  <img src="logo_sentinel_scan.jpg" alt="SentinelScan logo" width="600">
</p>

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20WSL2-4B8BBE)
![Status](https://img.shields.io/badge/Status-Stable-success)

**SentinelScan** is an educational Python application for network reconnaissance and basic local vulnerability correlation.

It combines TCP and UDP port discovery, service banner collection, an offline vulnerability database and multiple report formats in a simple command-line interface. The project is designed to teach network scanning concepts and safe result interpretation in authorized environments.

> [!WARNING]
> SentinelScan is intended only for systems you own or are authorized to test in writing. Scanning third-party systems without permission may be illegal or disruptive. The author accepts no responsibility for misuse.

![HTML report of a quick scan with probes: open ports, banners and two vulnerability matches](docs/report-example.png)

*Real report of `--quick --probes` against `127.0.0.1`. The OpenSSH 6.6.1 and nginx 1.14.0 services are simulated for the demo, so the vulnerability matching has something to find.*

## Table of Contents

- [Purpose](#purpose)
- [Features](#features)
- [How It Works](#how-it-works)
- [Validation Against Nmap](#validation-against-nmap)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Report Formats](#report-formats)
- [Vulnerability Database](#vulnerability-database)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Verifying the Source](#verifying-the-source)
- [Detecting a Scan (Blue Team)](#detecting-a-scan-blue-team)
- [Limitations](#limitations)
- [Responsible Use](#responsible-use)
- [Roadmap](#roadmap)
- [Security Policy](#security-policy)
- [License](#license)

## Purpose

SentinelScan provides a practical environment for learning:

- TCP and UDP port scanning
- IPv4 and IPv6 hostname resolution
- Banner grabbing
- Asynchronous worker pools
- Service and version correlation
- Structured report generation
- Basic authorization workflows
- Responsible network testing

It is not an exploitation framework and does not perform privilege escalation, brute force attacks or payload execution.

## Features

- Interactive terminal menu
- Non-interactive command-line mode
- Quick scan of common TCP and UDP ports
- Full TCP scan from port 1 to 65535
- Selected UDP checks for common services
- Single-port TCP or UDP banner grabbing
- Configurable timeout and concurrency (the thread pool really grows to the value requested, up to 1000)
- SIEM output: one JSON event per line for Wazuh or Elastic
- Optional active probes (`--probes`) that identify silent HTTP, TLS, RDP and SMB services
- Optional Rich console progress
- Separate TCP and UDP result keys
- IPv4 and IPv6 socket support
- Additional confirmation for external targets
- Text, JSON, CSV, HTML and SIEM (NDJSON) reports
- Daily operational logging with rotating log files
- Local vulnerability correlation without external API calls
- `open`, `closed` and `open|filtered` result states

## How It Works

1. The target is validated and resolved to an IP address.
2. The selected TCP and UDP tasks are placed in an asynchronous queue.
3. A limited worker pool executes socket checks.
4. A TCP connection receives a short banner sample when available. Binary greetings are decoded: a MySQL or MariaDB handshake is reported as `MySQL 8.0.43` instead of raw bytes, and every banner becomes one printable line of at most 256 characters.
5. UDP checks are reported as `open|filtered` when no response is received.
6. Captured banners are compared with the local vulnerability database.
7. TXT, JSON, CSV, HTML and NDJSON reports are generated, as requested, with ports in numeric order (22 before 110).

UDP scanning is inherently less reliable than TCP scanning. A lack of response is not proof that a UDP port is closed or open.

## Validation Against Nmap

Same machine (localhost, Windows 11), TCP ports 1 to 10000, December 2026. Nmap ran as a TCP connect scan (`-sT`), the same technique SentinelScan uses, so the comparison is fair.

| | SentinelScan 1.3 | Nmap 7.98 (`-sT -sV --version-light`) |
|---|---|---|
| Open ports found | 21 | 21, the same ones |
| Services identified by name and version | 3 (the ones that send a banner first, such as MySQL) | 13 (Nmap also sends probes to services that wait for the client) |
| Time | 20.6 s | 27.9 s (it also identifies services) |

Before version 1.3, `--concurrency` was silently capped at about 20 threads: 1,000 ports took 50.4 s. They now take 2.3 s.

The honest reading: port discovery matches Nmap; service identification does not, because that run only listened. Version 1.4 adds `--probes`, described below; the table was measured without it. In a later run on the same machine (20 open ports among the first 10,000), probes raised the services that return a banner from 3 to 13 and added about 2 seconds.

## Requirements

- Python 3.11 or newer
- Windows, Linux or WSL2
- No external dependency is required for the core program
- Rich is optional for colored output and progress bars

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/AJulianSec/SentinelScan.git
cd SentinelScan
```

### 2. Create a virtual environment

**Windows:**

```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS / WSL2:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install optional dependencies

```bash
python -m pip install rich
```

The basic interactive mode can run without third-party packages.

## Usage

### Interactive mode

```bash
python SentinelScan.py
```

The program asks for the exact consent message `I AGREE` before opening the menu.

Menu operations include:

1. Quick TCP and UDP scan
2. Full TCP scan from port 1 to 65535
3. Single TCP or UDP banner grab
4. Offline vulnerability analysis
5. Concurrency configuration
6. Last report path
7. Recent log entries
8. Exit

### Quick scan

```bash
python SentinelScan.py --target localhost --quick
```

### Banner grab

```bash
python SentinelScan.py --target localhost --banner --port 22 --protocol tcp
```

Valid port numbers range from 1 to 65535.

### Full scan

```bash
python SentinelScan.py --target localhost --full
```

A full TCP scan can take significant time and should only be used on authorized systems.

### Choose report formats

```bash
python SentinelScan.py --target localhost --quick --format txt
python SentinelScan.py --target localhost --quick --format json
python SentinelScan.py --target localhost --quick --format csv
python SentinelScan.py --target localhost --quick --format html
python SentinelScan.py --target localhost --quick --format siem
python SentinelScan.py --target localhost --quick --format all
```

`both` writes the text and JSON reports. `siem` writes one JSON event per line. `all` writes the five formats.

The default format is `all`.

### Available options

```text
--target TARGET
--quick
--full
--banner
--port PORT
--protocol {tcp,udp}
--timeout TIMEOUT
--concurrency CONCURRENT_TASKS
--format {txt,json,csv,html,siem,both,all}
--probes
--yes
--debug
-h, --help
```

External targets require explicit confirmation:

```bash
python SentinelScan.py --target example.com --quick --yes
```

Replace `example.com` only after obtaining written authorization to test that system.

### Active service probes

```bash
python SentinelScan.py --target localhost --quick --probes
```

HTTP, TLS, RDP and SMB servers wait for the client to speak first, so a scanner that only listens cannot name them. With `--probes`, every open TCP port that stayed silent receives the normal opening message of its protocol:

| Port | Probe | What the banner shows |
|---|---|---|
| 445 | SMB2 negotiate | Dialect, and whether signing is required (without it, NTLM relay is possible) |
| 3389 | X.224 connection request | Whether the server chose NLA, TLS or neither |
| 443, 8443 and other TLS ports | TLS handshake, then HTTP `HEAD` | `Server` header, or `TLS service` |
| Any other | HTTP `HEAD`, then TLS | `Server` header |

No credentials are sent and nothing is exploited, but it is noisier than listening: the requests reach the application logs. That is why it is off by default. SMB dialects are offered up to 3.0.2, so a server that also supports 3.1.1 is reported as 3.0.2. The TLS probe needs TLS 1.2 or newer.

## Report Formats

Reports are stored inside timestamped directories under `reports/`.

| Format | File | Main use |
|---|---|---|
| Text | `report.txt` | Human-readable summary and recommendations |
| JSON | `report.json` | Machine-readable automation and integrations |
| CSV | `report.csv` | Spreadsheet analysis |
| HTML | `report.html` | Browser-friendly visual report |
| SIEM | `report.ndjson` | One JSON event per line (open ports and vulnerability matches) for Wazuh, Elastic or any log collector |

Example SIEM event:

```json
{"sentinelscan": {"timestamp": "2026-12-22T21:30:00+00:00", "scanner": "sentinelscan", "target": "lab", "ip": "192.168.56.10", "event": "open_port", "protocol": "tcp", "port": 3306, "banner": "MySQL 8.0.43", "service": "mysql", "version": "8.0.43"}}
```

To read it with a Wazuh agent, point a `<localfile>` at the report with `<log_format>json</log_format>`. Rules can then match fields such as `sentinelscan.event` or `sentinelscan.severity`, for example to raise an alert when a database port shows up on a host that should not have one.

Operational events are appended to `logs/scanner.log`.

## Vulnerability Database

SentinelScan reads local entries from `vuln_db.txt`. Each line uses this format:

```text
service|version_expression|cve_id|cvss|severity|summary|recommendation
```

Example:

```text
openssh|>=5.4,<7.1|CVE-2016-0777|7.5|HIGH|OpenSSH client roaming example.|Upgrade OpenSSH.
```

A simple substring remains supported for compatibility:

```text
openssh|6.|CVE-2016-0777|7.5|HIGH|OpenSSH 6.x example.|Upgrade OpenSSH.
```

Matching requires a recognized service name and a compatible detected version. Lines beginning with `#` are treated as comments.

> [!IMPORTANT]
> The database included with the project is an offline educational example. It is not a maintained vulnerability feed and must not be interpreted as a definitive security assessment.

## Project Structure

```text
SentinelScan/
├── SentinelScan.py
├── vuln_db.txt
├── test_SentinelScan.py
├── pyproject.toml
├── requirements.txt
├── README.md
├── README.es.md
├── SECURITY.md
├── LICENSE
├── docs/
├── .github/
│   └── workflows/
│       ├── codeql.yml
│       └── tests.yml
├── logs/
└── reports/
```

Generated reports and logs are created next to the script in a writable source checkout.
When SentinelScan is installed outside a writable source checkout, set `SENTINELSCAN_DATA_DIR` to choose a writable data directory. Otherwise SentinelScan stores logs and reports under the operating-system user data directory.

## Testing

Run the unit test suite with:

```bash
python -m unittest discover -p "test_*.py"
```

The tests cover:

- Valid and invalid port numbers
- Banner service and version parsing
- Numeric version ranges
- Service and version vulnerability matching
- JSON report generation
- CSV result generation
- HTML output and character escaping
- Numeric port order in TXT, CSV and HTML reports
- Decoding of binary MySQL/MariaDB handshakes and cleaning of text banners
- Output on a legacy Windows console (cp1252) without crashing
- TCP and UDP checks with mocked sockets (no network needed)
- That `--concurrency` really runs checks in parallel
- SIEM output: one valid JSON event per line

GitHub Actions runs the test suite on Windows for pushes and pull requests.

## Verifying the Source

Each commit is identified by its Git hash, and GitHub Actions runs the tests on every push. A hash table inside the README cannot prove integrity (whoever changes the code can change the table) and goes stale with every commit, so compare downloads against a tagged release or the commit hash instead.

## Detecting a Scan (Blue Team)

Knowing what a scan looks like from the other side is half of the lesson. Run SentinelScan against your own lab and look for these traces:

| Where | What a scan leaves behind |
|---|---|
| Firewall log | One source address hitting many destination ports in a few seconds. Windows Firewall: enable logging of dropped packets in `pfirewall.log`. |
| IDS (Suricata, Snort, Zeek) | Port-scan rules and connection-count thresholds fire; Zeek's `conn.log` shows many short connections with state `REJ` or `S0`. |
| Service logs | Banner grabbing opens a connection and closes it without logging in: `sshd` logs "Connection closed by ... [preauth]", MySQL logs aborted connections. |
| Application logs (`--probes`) | Web servers log a `HEAD /` request with user agent `SentinelScan`; RDP and SMB see negotiations that never reach a login. |
| SIEM (Wazuh, Elastic) | Correlation rules group those events by source IP and raise a reconnaissance alert. |

Mitigation: expose only the services you need, bind internal ones (such as MySQL) to `127.0.0.1` or an internal interface, filter by source with the firewall, and rate-limit or block sources that probe many ports (`fail2ban`, IPS rules). Hiding version strings reduces what a banner reveals, but it is not a replacement for patching.

## Limitations

- Banner grabbing cannot always identify the software or exact version.
- UDP responses are difficult to interpret reliably.
- An offline example database cannot replace current vulnerability intelligence.
- Version correlation may produce false positives or false negatives.
- A full scan is resource-intensive and can take a long time.
- The additional authorization prompt is a user safeguard, not an access-control system.
- The current result format is primarily educational and should not replace a professional security assessment.

## Responsible Use

Use SentinelScan only in these situations:

- On localhost
- On virtual machines you control
- Inside an isolated laboratory
- On systems covered by explicit written authorization
- Within an organization where network scanning is approved

Do not use SentinelScan to assess production systems or third-party networks without consent.

## Roadmap

Potential future improvements include:

- Modular package structure
- SQLite or JSON vulnerability database
- CVSS and CVE reference links
- JSON configuration profiles
- Port exclusion and custom port lists
- More precise TCP state handling
- HTML dashboard enhancements
- Optional local web interface
- Packaging and signed releases

## Security Policy

To report a vulnerability privately, see [SECURITY.md](SECURITY.md).

## License

[PolyForm Strict 1.0.0](LICENSE) ([official page](https://polyformproject.org/licenses/strict/1.0.0)). Free for noncommercial use. You may not sell it, redistribute it, modify it or build new works based on it. The source is public to read and learn from, but this is not an open source license.

Versions published before 28 December 2026 were released under the MIT License and keep it. Third-party dependencies keep their own licenses.

## Author

Developed by **Adrià Julián** as an educational cybersecurity project.
