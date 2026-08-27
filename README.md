# SSH Brute-Force Log Analyzer

A tool for analyzing SSH logs (`auth.log`) to detect brute-force
attacks. It flags IP addresses with multiple failed login attempts
within a defined time window, and checks whether a successful login
followed the attack (a sign of possible compromise).

## Why

Brute-force remains one of the most common attack vectors against
SSH services. Manually reviewing logs doesn't scale — this script
automates a basic detection rule similar to those used in SIEM
systems (e.g. "N failed logins within M seconds from one source →
alert").

## How it works

1. **Parsing** (`log_analyzer.py`) — uses regular expressions to
   extract `Failed password` and `Accepted password` entries from
   the log: timestamp, username, IP address.
2. **Detection** — groups failed attempts by IP and looks for a
   sliding window (`--window`, default 60 sec) in which the number
   of attempts exceeds a threshold (`--threshold`, default 5).
3. **Compromise check** — cross-references IPs flagged as attackers
   against successful logins. If a flagged IP later logged in
   successfully, this is highlighted as a critical event.
4. **Report** — printed to the console, and optionally saved as JSON
   (`--json-out`) for further processing (e.g. sending to a ticketing
   system or dashboard).

## Usage

```bash
# Generate a sample log with a simulated attack
python3 generate_sample_log.py

# Run the analysis
python3 log_analyzer.py --file sample_auth.log

# With custom parameters and a JSON report
python3 log_analyzer.py --file sample_auth.log --threshold 5 --window 60 --json-out report.json
```

## Example output

```
[!] ALERT #1 — IP: 185.220.101.47
    Attempts in window: 5 (from 2026-08-26T03:10:05 to 2026-08-26T03:10:20)
    Total failed attempts from this IP: 12
    Targeted users: admin, oracle, root

!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  CRITICAL: successful login from a previously flagged IP
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  -> 185.220.101.47 successfully logged in as 'root' at 2026-08-26 03:10:42
```

## Testing

| Test | What it verifies |
|---|---|
| Standard run on `sample_auth.log` | Basic detection logic works |
| Empty log file | Script doesn't crash on missing data |
| Nonexistent file path | Graceful error handling, no traceback |
| High `--threshold` (above real attempt count) | No false positives when threshold isn't reached |
| Adjusted `--window` | Sliding window logic behaves correctly |

## Possible improvements (roadmap)

- Support for other log formats (nginx access log, Windows Event Log)
- IP geolocation via API (e.g. ipinfo.io) for alert context
- Threat intelligence integration (IP lookups via AbuseIPDB/VirusTotal)
- Export alerts in a format compatible with real SIEM tools (e.g. CEF)
- Web dashboard for visualization (Flask + Chart.js)

## Tech stack

Python 3, standard library only (`re`, `argparse`, `json`,
`collections`, `datetime`) — no external dependencies, so it runs
on any machine without installing packages.
