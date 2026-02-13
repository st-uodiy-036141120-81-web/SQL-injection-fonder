# SQLProbe v2.0 — Professional SQL Injection Scanner

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Security-Research-red?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Version-2.0.0-orange?style=for-the-badge" />
</p>

> ⚠️ **For authorized penetration testing and security research only.**
> Use this tool exclusively against systems you own or have **explicit written permission** to test.

---

## Overview

**SQLProbe** is a professional, multi-technique SQL injection vulnerability scanner written in Python.
It detects injection points across GET and POST endpoints using four independent detection methods,
making it highly effective even against blind injection scenarios where no visible error is returned.

---

## Detection Techniques

| Technique | Method | Confidence |
|---|---|---|
| **Error-Based** | Injects payloads that trigger visible DBMS error messages | ⭐⭐⭐ CRITICAL |
| **Boolean-Based Blind** | Compares page content under true/false conditions | ⭐⭐ HIGH |
| **Time-Based Blind** | Measures response delay caused by `SLEEP`/`WAITFOR` payloads | ⭐⭐ HIGH |
| **Union-Based** | Probes in-band data extraction via `UNION SELECT` | ⭐⭐⭐ CRITICAL |

### DBMS Coverage

- **MySQL / MariaDB**
- **PostgreSQL**
- **Microsoft SQL Server (MSSQL)**
- **Oracle Database**
- **SQLite**

---

## Features

- 🔍 **Multi-technique detection** — four independent methods for maximum coverage
- ⚡ **Concurrent scanning** — configurable thread pool for faster assessment
- 🎭 **Realistic User-Agent rotation** — reduces trivial bot-filter bypasses
- 🍪 **Full auth support** — cookies, custom headers for authenticated scans
- 🌐 **Proxy integration** — route traffic through Burp Suite or OWASP ZAP
- 📄 **JSON reporting** — structured output ready for CI/CD integration
- 🔇 **Quiet mode** — clean output for scripting and automation
- 🛑 **Stop-on-first** — skip redundant tests once a vulnerability is confirmed

---

## Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/sqlprobe.git
cd sqlprobe

# Install dependencies
pip install requests colorama
```

No external tools required. Pure Python.

---

## Usage

### Basic GET Scan

```bash
python sqlprobe.py -u "http://testphp.vulnweb.com/listproducts.php?cat=1"
```

### POST Form Scan (Login Page)

```bash
python sqlprobe.py -u "http://target.local/login" \
  -m POST \
  -d "username=admin&password=test"
```

### Authenticated Scan with Session Cookie

```bash
python sqlprobe.py -u "http://target.local/profile?id=5" \
  --cookies "PHPSESSID=abc123; role=user"
```

### Full Options

```bash
python sqlprobe.py -u "http://target.local/page?id=1" \
  --threads 10 \
  --timeout 20 \
  --delay 0.5 \
  --proxy http://127.0.0.1:8080 \
  --output report.json \
  --fast \
  --stop-on-first
```

---

## Command-Line Reference

| Flag | Default | Description |
|---|---|---|
| `-u / --url` | *(required)* | Target URL |
| `-m / --method` | `GET` | HTTP method: `GET` or `POST` |
| `-d / --data` | — | POST body: `"param=val&param2=val2"` |
| `--cookies` | — | Cookie string: `"name=val; name2=val2"` |
| `--headers` | — | Extra headers as JSON: `'{"X-Token":"abc"}'` |
| `-p / --proxy` | — | Proxy URL: `http://127.0.0.1:8080` |
| `--timeout` | `15` | Request timeout in seconds |
| `--no-ssl-verify` | — | Disable SSL certificate verification |
| `--delay` | `0.0` | Delay between requests (rate limiting) |
| `-t / --threads` | `5` | Concurrent scanning threads |
| `--fast` | — | Error-based + boolean-based only |
| `--stop-on-first` | — | Stop after first confirmed vulnerability |
| `--time-threshold` | `4.5` | Min delay (s) to flag time-based injection |
| `-o / --output` | — | Save JSON report to file |
| `-q / --quiet` | — | Suppress banner and info messages |

---

## Example Output

```
  ____  ___  _     ____            _
 / ___||/ _ \| |   |  _ \ _ __ ___| |__   ___
 \___ \| | | | |   | |_) | '__/ _ \ '_ \ / _ \
  ___) | |_| | |___|  __/| | |  __/ |_) |  __/
 |____/ \__\_\_____|_|   |_|  \___|_.__/ \___|

  Professional SQL Injection Vulnerability Scanner
  Version 2.0.0  |  For Authorized Testing Only

[14:22:01] [INFO]  Starting scan → http://testphp.vulnweb.com/listproducts.php?cat=1
[14:22:01] [INFO]  Method: GET  |  Threads: 5  |  Fast: False
────────────────────────────────────────────────────────────────────────
[14:22:03] [INFO]  Detected 1 parameter(s): cat
[14:22:04] [OK]    Finished testing parameter: [cat]

════════════════════════════════════════════════════════════════════════
  SQLProbe Scan Report  —  2024-05-01T14:22:05

  Target      : http://testphp.vulnweb.com/listproducts.php?cat=1
  Parameters  : cat
  Started     : 2024-05-01T14:22:01
  Completed   : 2024-05-01T14:22:05

  ⚠  1 VULNERABILITY(IES) FOUND

  [1] CRITICAL  —  Error-Based
       Parameter : cat
       Method    : GET
       Payload   : '
       DB Hint   : MySQL
       Evidence  : You have an error in your SQL syntax; check the manual...

════════════════════════════════════════════════════════════════════════
```

---

## JSON Report Structure

```json
{
  "tool": "SQLProbe v2.0",
  "target": "http://target.local/page?id=1",
  "scan_start": "2024-05-01T14:22:01",
  "scan_end":   "2024-05-01T14:22:08",
  "total_requests": 47,
  "tested_parameters": ["id"],
  "vulnerabilities": [
    {
      "severity":      "CRITICAL",
      "type":          "Error-Based",
      "parameter":     "id",
      "method":        "GET",
      "payload":       "'",
      "db_hint":       "MySQL",
      "evidence":      "You have an error in your SQL syntax...",
      "response_time": 0.0,
      "url":           "http://target.local/page?id='"
    }
  ],
  "errors": []
}
```

---

## CI/CD Integration

SQLProbe exits with code `1` if vulnerabilities are found, `0` if clean — making it easy to gate deployments:

```yaml
# GitHub Actions example
- name: SQL Injection Scan
  run: |
    python sqlprobe.py -u "${{ env.STAGING_URL }}" -q -o report.json
  continue-on-error: false
```

---

## Legal Notice

This tool is provided for **educational and authorized security testing purposes only**.
The author is not responsible for any illegal use. Always obtain proper written authorization
before testing any system you do not own.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
