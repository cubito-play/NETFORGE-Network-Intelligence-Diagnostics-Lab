# Traffic Intelligence

Traffic Intelligence passively reads per-interface counters provided by the
operating system. It does not capture packets or generate traffic.

## Commands

```powershell
python netforge.py traffic interfaces
python netforge.py traffic interfaces --json
python netforge.py traffic stats
python netforge.py traffic stats --json
python netforge.py traffic speed --interval 1 --count 5
python netforge.py traffic speed --interval 0.5 --count 10 --json
python netforge.py traffic history --limit 50 --interface "Wi-Fi"
python netforge.py traffic history --json
python netforge.py traffic summary
python netforge.py traffic summary --json
```

- `interfaces` reports one real snapshot from
  `psutil.net_io_counters(pernic=True)`, along with interface state from
  `psutil.net_if_stats()`.
- `stats` takes and stores a sample; rates are shown only when the process has
  a prior usable sample for that interface.
- `speed` samples at the requested interval. `--interval` must be between
  0.1 and 60 seconds; `--count` must be between 1 and 100; the total wait time
  is capped at five minutes. Ctrl+C stops monitoring and retains the samples
  already collected.
- `history` returns recent per-interface samples from the bounded in-memory
  store. `--interface` filters by the exact OS interface name.
- `summary` takes a new snapshot and summarizes current cumulative counters,
  measured byte deltas, rates, errors/drops, and the available rate timeline.

Every command accepts `--json`. JSON output excludes the Rich banner and
preserves unavailable measurements as `null`.

## Counter and rate semantics

The OS counters (`bytes_sent`, `bytes_received`, packets, errors, and drops)
are accumulated values reported by the network stack. They are not speeds and
are not necessarily limited to the NETFORGE process session.

Upload/download rates use the difference between two byte-counter readings
divided by the actual elapsed monotonic time between those readings:

```text
bytes per second = (current counter - previous counter) / elapsed seconds
```

KB/s and MB/s use decimal units: 1 KB = 1,000 bytes and 1 MB = 1,000,000
bytes. A successful interval with no counter increase is a measured 0 B/s;
missing counters, a first sample, a counter decrease, or an invalid interval
do not produce a fabricated rate. A decrease is reported as a counter reset;
the unaffected direction can still have a valid rate.

`TrafficSummary.total_bytes_*` reports currently observed cumulative OS
counters. `observed_bytes_*` sums deltas only across intervals for which the
relevant direction was measured. Average rates are calculated from those
observed deltas over the elapsed durations represented in history. Maximum
rates and the evolution timeline are based on measured intervals only.

## Status and availability

Each sample records the original interface name, its current operational
state when available, source, timestamp, interval, deltas, and per-direction
rates. The collector distinguishes complete, partial, and unavailable
snapshots. The analyzer marks first samples, reset counters, invalid
intervals, and interfaces not reported in a later snapshot. An unreported
interface is not automatically called disconnected; its state is unknown.

The in-memory history is thread-safe and bounded (default: 1,000 per-interface
samples; configurable up to 100,000 through the module API). It is process
local, so a separate CLI invocation starts with empty rate history. SQLite
persistence is not implemented.

The module does not classify high traffic as malicious, alter network
settings, inspect packet contents, intercept communications, or collect
credentials.
