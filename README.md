# NETFORGE — Network Intelligence & Diagnostics Lab V1.0

NETFORGE is a Windows-oriented Python CLI for authorized network
intelligence, diagnostics, monitoring, auditing, and reporting.

## Current status

Phase 2 is implemented. The Phase 3 Diagnostic Engine, Connectivity
Diagnostics deliverable, Connection Analyzer, and Router Intelligence are
also implemented. Phase 4 Traffic Intelligence now reads Windows per-interface
I/O counters, calculates rates from timed samples, and keeps bounded
process-local history. Network Monitor reuses Traffic Intelligence to collect
session samples and events, with optional low-cadence gateway/DNS checks.
Alert Engine evaluates those observed samples and events against conservative,
configurable rules. Rule preferences persist locally; alert history remains
bounded and process-local.
The analyzer reads TCP/UDP socket metadata with psutil, reports
permission/process gaps, and supports combined filters, pagination,
process/state summaries and JSON output. Router Intelligence reuses local
route, neighbor-cache and ICMP observations. `diagnostics full` integrates
these collectors and the Diagnostic Engine. Active MTU/fragmentation probes
and destination/TCP reachability tests remain pending and are reported as
limitations rather than simulated results.

## Requirements

- Python 3.12 or newer
- Windows or another supported desktop OS
- Administrator privileges only for operations that explicitly require them

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python netforge.py --help
```

## Running

```powershell
python netforge.py
python netforge.py system info
python netforge.py network overview
python netforge.py dns analyze example.com
python netforge.py diagnostics ping 192.168.1.1
python netforge.py diagnostics trace example.com
python netforge.py diagnostics gateway
python netforge.py diagnostics dns example.com
python netforge.py diagnostics connectivity example.com
python netforge.py diagnostics full
python netforge.py diagnostics full --json
python netforge.py connections list
python netforge.py connections listening
python netforge.py connections process
python netforge.py connections stats
python netforge.py router profile
python netforge.py router diagnose
python netforge.py router history
python netforge.py router compare
python netforge.py traffic interfaces
python netforge.py traffic stats
python netforge.py traffic speed --interval 1 --count 5
python netforge.py traffic history
python netforge.py traffic summary
python netforge.py monitor start --interval 1 --duration 60
python netforge.py monitor start --interval 2 --connectivity --connectivity-interval 30
python netforge.py monitor status
python netforge.py monitor history --limit 50
python netforge.py alerts list
python netforge.py alerts summary
python netforge.py alerts rules
python netforge.py alerts history --json
python netforge.py report generate
```

Traffic commands are read-only and use `psutil.net_io_counters(pernic=True)`.
They support `--json`; `traffic speed` has a five-minute maximum monitoring
duration and can be stopped with Ctrl+C. The first sample reports counters but
does not claim a rate. History is bounded and exists only for the lifetime of
the current process, so it is not retained between separate CLI invocations.
See [docs/traffic-intelligence.md](docs/traffic-intelligence.md) for rate,
counter, and average semantics.

Network Monitor runs in the foreground. Supply `--duration` to stop
automatically, or omit it and press Ctrl+C. `--connectivity` opts into bounded
gateway ICMP and DNS checks; they are not run by default. Monitor state and
history are in-memory and process-local; there is no background service or
`monitor stop` command. See [docs/network-monitor.md](docs/network-monitor.md).

### Phase 4 Alert Engine

```powershell
python netforge.py alerts list
python netforge.py alerts list --status active --json
python netforge.py alerts show ALERT_ID
python netforge.py alerts acknowledge ALERT_ID
python netforge.py alerts rules
python netforge.py alerts rules download_rate_high --threshold 30000000 --consecutive 3
python netforge.py alerts rules dns_failures --disable
python netforge.py alerts history --limit 100 --json
```

Alerts are generated only from monitor samples and events. Rules use
consecutive observations, bounded history, deduplication, and cooldowns. Their
enablement and thresholds are stored in `%USERPROFILE%\.netforge\config.json`;
alerts themselves are not persisted across process exits. Acknowledging does
not resolve an alert, and high traffic or interface changes are not threat
classifications. See [docs/alert-engine.md](docs/alert-engine.md).

### Phase 2 commands

```powershell
python netforge.py system interfaces
python netforge.py network overview
python netforge.py network discover --cidr 192.168.1.0/24 --timeout 0.5 --workers 32
python netforge.py ip analyze 192.168.1.10
python netforge.py ip subnet 192.168.1.0/24
python netforge.py ip compare 192.168.1.0/24 192.168.2.0/24
python netforge.py ip contains 192.168.1.20 192.168.1.0/24
python netforge.py dns analyze example.com
python netforge.py dns lookup example.com A
python netforge.py dns lookup example.com MX --server 1.1.1.1
python netforge.py dns compare example.com A --servers 1.1.1.1,8.8.8.8
```

Network discovery is restricted to IPv4 networks classified as private or
reserved/local by Python and limited to at most 1024 addresses. Absence of a
response is reported as "not observed", not as proof that a device is offline.

### Phase 3 Connectivity Diagnostics

```powershell
python netforge.py diagnostics ping 192.168.1.1 --count 5 --timeout-ms 1000
python netforge.py diagnostics ping example.com --continuous
python netforge.py diagnostics trace example.com --max-hops 20 --timeout-ms 1000
python netforge.py diagnostics trace 2001:db8::1 --ipv6
python netforge.py diagnostics gateway
python netforge.py diagnostics dns example.com --timeout 3
python netforge.py diagnostics connectivity example.com
```

Continuous ping can be stopped with Ctrl+C. Each native process has a timeout
and is stopped before NETFORGE returns. Missing ICMP replies and trace hops are
reported as non-observations; they do not prove that a device or route is down.
Latency is reported only when parsed as an exact measurement. Windows native
command output is decoded using the active system encoding with fallbacks.

### Phase 3 Full Diagnostics

```powershell
python netforge.py diagnostics full
python netforge.py diagnostics full --json
python netforge.py diagnostics full --dns-name example.com --json
```

The staged report collects machine/network configuration once, runs bounded
gateway ICMP and DNS checks, reuses the gateway observation in Router
Intelligence, inventories local connections, and correlates available facts
with the Diagnostic Engine. Each stage reports its status, elapsed time,
source, errors and unavailable data. A failed stage does not suppress later
independent stages. JSON includes every stage and makes unknown destination
and TCP reachability explicit.

The report includes configured interface MTUs but does not perform active
fragmentation tests. Destination ICMP and TCP service probes are also not part
of this workflow. See [docs/full-diagnostics.md](docs/full-diagnostics.md) for
the orchestration flow and limitations.

### Phase 3 Connection Analyzer

```powershell
python netforge.py connections list
python netforge.py connections list --protocol TCP --state ESTABLISHED
python netforge.py connections list --remote-ip 203.0.113.8 --remote-port 443
python netforge.py connections list --pid 1234 --process chrome --limit 50 --offset 0
python netforge.py connections list --json
python netforge.py connections listening --local-port 443
python netforge.py connections process --pid 1234
python netforge.py connections process --name chrome --json
python netforge.py connections stats --top 20
python netforge.py connections stats --json
```

The analyzer is observational. Windows may omit PIDs or deny process metadata
for protected processes; such records are retained with explicit availability
statuses. Administrator privileges are not requested automatically. JSON
output is emitted without a banner and includes source, status, timing, errors,
and pagination metadata.

### Phase 3 Router Intelligence

```powershell
python netforge.py router profile
python netforge.py router profile --json
python netforge.py router diagnose --count 5 --timeout-ms 1000
python netforge.py router diagnose --json
python netforge.py router history --limit 50 --json
python netforge.py router compare --interval 1 --json
```

The router module observes the configured gateway/interface, looks up the
gateway MAC only in the local Windows neighbor cache, and matches its OUI
against NETFORGE's bundled prefix table. It never substitutes the computer's
adapter MAC for the gateway. An unrecognized OUI is reported as unknown, while
an unavailable MAC is reported separately. ICMP non-response is not proof the
gateway is down; MAC/interface changes are observations, not attack findings.

Observation storage is bounded process-local memory, not persistent storage.
Consequently, a standalone `history` invocation normally starts empty.
`compare` gathers two fresh observations when no in-process history exists;
it can compare against an earlier observation only when called within a
long-lived process using the module API. SQLite history is future work.

### Phase 4 Traffic Intelligence

```powershell
python netforge.py traffic interfaces
python netforge.py traffic interfaces --json
python netforge.py traffic stats
python netforge.py traffic speed --interval 1 --count 5
python netforge.py traffic speed --interval 0.5 --count 10 --json
python netforge.py traffic history --limit 50 --interface "Wi-Fi"
python netforge.py traffic summary --json
```

`interfaces` shows counters currently reported for each interface; `stats`
also includes rates when an earlier sample exists in the same process.
`speed` takes a bounded series of samples and can be interrupted with Ctrl+C.
`history` reads the bounded in-memory sample store, and `summary` reports
cumulative OS counters, measured interval deltas, average/maximum rates, and
the observed rate timeline. All commands support `--json`.

Counters are totals reported by Windows since the relevant counters were
initialized or reset; they are not current speeds. Rates are byte-counter
differences divided by the actual elapsed time between readings. The displayed
KB/s and MB/s use decimal units (1 KB = 1,000 bytes). A first sample has no
rate, and missing/reset counters are not treated as zero. History is
process-local and is not preserved between standalone CLI invocations. See
[docs/traffic-intelligence.md](docs/traffic-intelligence.md) for details.

## Configuration

NETFORGE stores non-sensitive configuration and logs under
`%USERPROFILE%\.netforge`. Credentials and private packet content are never
stored.

## Tests

```powershell
python -m pytest
```

## Authorized use

Use NETFORGE only on networks and devices you own or administer, or for which
you have explicit authorization. Disabling safeguards or attempting prohibited
activity is outside the scope of this project.
