# Network Monitor

Network Monitor follows operating-system interface counters and optional
connectivity diagnostics during a foreground session. It reuses the
Traffic Intelligence `TrafficService`; it does not duplicate its collector or
rate calculations.

## Commands

```powershell
python netforge.py monitor start
python netforge.py monitor start --interval 1 --duration 60
python netforge.py monitor start --interval 2 --duration 300 --interface "Wi-Fi"
python netforge.py monitor start --connectivity --connectivity-interval 30
python netforge.py monitor start --duration 10 --connectivity --dns-name example.com --json
python netforge.py monitor status
python netforge.py monitor status --json
python netforge.py monitor history --limit 50
python netforge.py monitor history --interface "Wi-Fi" --category connectivity_changed --json
```

`monitor start` runs in the foreground. It samples immediately, then follows
the requested interval. `--interval` is 0.1–60 seconds. Optional `--duration`
is 0.1 seconds to 24 hours; without it the monitor continues until Ctrl+C.
Collection is synchronous, so a slow sample delays the next update rather than
creating overlapping or queued work. The scheduler records skipped cadence
slots in a `collection_delay` event. The session, sample, and event
collections have real elapsed-time metadata.

Each sample uses Traffic Intelligence counters, measured rates, packet counts,
errors, drops, and operational state where available. `--interface` limits
display and event analysis to the exact interface name but does not change the
underlying system collector. No observed traffic is not interpreted as a
disconnected interface.

## Connectivity checks

Connectivity checks are disabled by default. When `--connectivity` is enabled,
the monitor reuses Connectivity Diagnostics for one gateway ICMP request and
one DNS A query, initially and then at the configured cadence. The cadence
must be 5–3,600 seconds; checks run on the next interface sample at or after
that time, so they will not run more often than the configured cadence. The
default DNS name is `example.com` and can be changed with `--dns-name`.

Each check distinguishes `success`, `failure_observed`, `timeout`,
`inconclusive`, and `not_run` (per-sample aggregate status). A DNS NXDOMAIN
response demonstrates that a DNS response was received, not that the queried
name exists. An ICMP timeout or missing gateway reply does not prove that the
gateway or Internet is unavailable. Each check records its source, target,
detail, and elapsed time. The existing diagnostic collectors apply their own
timeouts; connectivity checks run sequentially and can extend a sample beyond
the interface interval.

## Events and history

Events include interface detection and non-observation, reported interface
state changes, substantial rate changes, rising error/drop counters,
connectivity status changes, collection failures, and skipped schedule slots.
Each event carries a timestamp, category, description, evidence, and optional
interface. The default substantial-rate threshold is a 1 MB/s change in the
combined upload/download rate; it is configurable via the module API.
Events describe observations only and do not infer attacks or causes.

Samples and events are held in bounded, thread-safe, process-local memory (up
to 1,000 samples and 2,000 events by default). `monitor status` and
`monitor history` can inspect this state only in the same running Python
process. A standalone `monitor start` invocation exits when its session ends,
so a later CLI invocation begins with empty monitor history. There is no
background daemon, persistence, or `monitor stop` command.

## Safety and limitations

Monitoring reads counters from `psutil.net_io_counters(pernic=True)` and
interface state from Traffic Intelligence. It does not capture packets,
intercept communications, collect credentials, scan networks, generate
traffic, or change system configuration. Optional gateway/DNS checks produce
only limited diagnostic traffic. Interface counters may be cumulative since
the OS or driver initialized them and are not an application-specific traffic
accounting source.
