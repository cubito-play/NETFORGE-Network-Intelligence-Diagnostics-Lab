# NETFORGE Architecture

## Runtime flow

`netforge.py` creates the Typer application from `cli/app.py`. Commands delegate
to `core/engine.py`, which owns configuration, logging, and shared platform
services. Feature modules will remain behind domain-specific interfaces and
must not format terminal output themselves.

## Phase 1 boundaries

The foundation includes application startup, configuration, logging,
read-only platform data, privilege detection, command registration, Rich
formatting, and the test suite. Packet capture, SQLite history, and report
formats are intentionally not implemented.

## Phase 2 implementation

Phase 2 adds four domain modules:

- `modules/system`: `psutil` and Windows read-only commands for interfaces,
  addresses, gateways, DNS, DHCP and routes.
- `modules/discovery`: bounded local IPv4 ICMP probes, Windows ARP data,
  reverse-DNS lookup and a small bundled OUI manufacturer prefix table.
- `modules/ip`: standard-library `ipaddress` validation and calculations.
- `modules/dns`: dnspython record queries, status classification and server
  comparison.

Presentation remains in `cli/commands.py`. Module APIs return dataclasses or
tuples and do not import Rich. Network operations accept explicit limits and
return partial results rather than claiming complete observations.

## Phase 3 Connectivity Diagnostics (first deliverable)

`modules/diagnostics/models.py` contains immutable typed result models.
`modules/diagnostics/collectors.py` owns bounded Windows `ping.exe` and
`tracert.exe` execution, decoding, parsers, and gateway/DNS collection. Native
processes run without a shell, have explicit timeouts, and are killed/waited
when interrupted or expired. Rich presentation remains in
`cli/commands.py`. The collectors reuse Phase 2's system and DNS modules and
submit tri-state observations to `modules/diagnostic_engine`.

The diagnostic engine distinguishes observed, unavailable and unknown facts.
Potential causes have low confidence when based on non-response alone. A route
gap is only called apparent if later hops answer. Precise RTT statistics omit
values reported only as less-than-one-millisecond bounds.

## Phase 3 Connection Analyzer

`modules/connections/models.py` defines immutable connection, inventory,
process-count and statistics models. `collector.py` reads system-wide
TCP/UDP sockets from `psutil.net_connections(kind="inet")`, associates process
names where accessible, applies validated combined filters and paginates.
Missing PID, inaccessible process, exited process and inapplicable UDP/listener
endpoints have distinct status values. `analysis.py` aggregates protocols,
states, process counts and listening endpoints. Rich tables and JSON are
rendered by the `connections` Typer group; collection and analysis have no Rich
dependency.

The analyzer never mutates sockets or processes. Active MTU, destination
reachability and TCP service tests remain pending.

## Phase 3 Router Intelligence

`modules/router/models.py` defines immutable gateway profiles, timestamped
observations and conservative comparison results. `service.py` reuses System
Intelligence routes/interfaces, the Phase 2 ARP and OUI helpers, and the
Connectivity Diagnostics gateway probe. IPv6 neighbor data is read from the
Windows neighbor cache; it is never inferred from the local adapter MAC.
`store.py` provides a bounded, thread-safe in-memory `ObservationStore`
interface that can be replaced by future persistent storage without changing
the service contract.

The router service is observational only. A missing ICMP reply is recorded as
no response/timeout and never proves that the gateway is down. MAC changes are
reported as observed differences with benign explanations, not as attacks.
Rich output and JSON serialization remain in the `router` Typer group;
collectors and models do not depend on Rich. Since memory does not survive a
CLI process exit, `router compare` gathers two snapshots when invoked without
existing process history. Persistent SQLite history is not implemented.

## Phase 3 Full Diagnostics Orchestration

`modules/diagnostics/full.py` owns `run_full_diagnostics` and the unified
report/stage models. The orchestration order is System Intelligence,
Connectivity Diagnostics, Router Intelligence, Connection Analyzer, then
Diagnostic Engine. It captures the machine/network snapshot once and supplies
that same snapshot to gateway, DNS and router services. When available, the
gateway ping result is reused by Router Intelligence instead of probing it a
second time.

Each stage records elapsed time, source, status, errors and unavailable data.
Collector exceptions and operation timeouts are captured at the stage
boundary; later independent stages still run. Ctrl+C or an injected
cancellation check stops new work and marks remaining stages skipped. Existing
collectors retain their own process/request timeouts. The synchronous
`psutil.net_connections` call has no separate forcibly enforced deadline; its
duration is recorded and permission/OS errors are reported.

The Diagnostic Engine receives tri-state facts: local addressing, gateway,
DNS, interface and route status. Destination ICMP and TCP service reachability
remain unknown because the full workflow does not probe an arbitrary external
host or service. Interface MTU values are reported, but active MTU/fragment
testing is deliberately not implemented: localized Windows ping errors and
ICMP filtering do not provide sufficiently reliable evidence for a safe,
portable conclusion.

Rich rendering is confined to the CLI. `FullDiagnosticReport.as_dict()` emits
the stage results, summary, central findings and explicit limitations as JSON.

## Phase 4 Traffic Intelligence

`modules/traffic/models.py` defines immutable counter, snapshot, rate sample,
monitor result, evolution, and summary models. `collector.py` reads real
per-interface byte, packet, error, and drop counters from
`psutil.net_io_counters(pernic=True)` and operational state from
`psutil.net_if_stats()`. Interface names are retained as reported by the OS;
unavailable fields remain `null` and errors are recorded rather than replaced
with zero.

`analyzer.py` derives upload/download rates from byte-counter differences and
the measured monotonic time between snapshots. It marks first observations,
invalid intervals, counter resets, incomplete counters, and interfaces absent
from a later snapshot explicitly. An absent interface is not automatically
classified as disconnected. `service.py` coordinates sampling and exposes a
bounded, thread-safe in-memory history interface designed for a future
SQLite-backed store. Monitoring is limited to five minutes and responds to
Ctrl+C without spawning worker processes.

Traffic CLI rendering is confined to `cli/commands.py`. Cumulative OS counters
are distinguished from measured interval rates and averages over the available
history. No packet contents are captured, and high traffic volume is not
classified as malicious.

## Phase 4 Network Monitor

`modules/monitor/models.py` defines typed connectivity checks, monitor samples,
events, session status, and results. `service.py` reuses the existing
`TrafficService` for all interface counters and rates and owns a synchronous
single-session loop plus a bounded `MonitorHistoryStore` interface. The
default implementation stores up to 1,000 samples and 2,000 events in
process-local memory. There are no worker queues or overlapping collection
tasks.

`scheduler.py` uses monotonic deadlines and skips missed cadence slots when
collection takes longer than the configured interval; it never queues
catch-up samples. `analyzer.py` emits events only for observed interface,
counter, rate, connectivity, or collection changes. A missing interface is
reported as not observed rather than confirmed disconnected. Rate-change
events use a 1 MB/s default combined-rate delta threshold. High traffic and
connectivity anomalies are not classified as attacks.

Optional connectivity checks reuse Connectivity Diagnostics once at session
start and then at the configured minimum cadence (default 30 seconds; minimum
5 seconds), using one gateway ICMP request and one DNS A query. The same
System Intelligence snapshot is supplied to both checks. Gateway non-response
does not establish internet loss. Connectivity checks are disabled unless
explicitly requested.

The `monitor start` command runs in the foreground and supports a bounded
duration or Ctrl+C cancellation. `status` and `history` expose only the current
process's in-memory state. The CLI does not create a persistent background
service, so a separate invocation cannot attach to or stop a previous
session; persistent storage and a `stop` command are not implemented.

## Phase 4 Alert Engine

`modules/alerts/models.py` defines immutable rule, alert, summary, and
processing-result models. `rules.py` contains conservative built-in
definitions and validates persisted settings. `manager.py` stores rule
preferences through `ConfigManager` and manages a bounded in-memory alert
history with filtering, acknowledgement, resolution, deduplication, and
cooldown. `engine.py` evaluates Traffic Intelligence samples and Network
Monitor events/check results with consecutive-observation requirements.
Unknown or incomplete observations reset consecutive streaks without being
treated as successful measurements or automatically resolving active alerts.

`service.py` is the integration boundary for Network Monitor callbacks. Its
evaluation is local and bounded, and it catches alert-processing failures so
they do not stop the monitoring loop; those failures are returned and retained
in a short process-local error list. No alert worker queue or persistent
service is created. CLI commands render Rich or JSON output separately from
the module layer.

Only rule settings persist in `%USERPROFILE%\.netforge\config.json`. Alert
records, occurrence counts, and monitor correlations are bounded,
process-local memory and disappear when the process exits. Alert severity
describes operational importance, not threat likelihood. High traffic,
interface changes, and connectivity non-response are not treated as evidence
of an attack or as proof of internet unavailability.
