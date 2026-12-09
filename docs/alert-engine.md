# Alert Engine

NETFORGE Alert Engine converts observed Traffic Intelligence samples and
Network Monitor events into deduplicated operational alerts. It does not
capture packets, generate traffic, change network settings, or classify
conditions as attacks.

## Commands

```powershell
python netforge.py alerts list
python netforge.py alerts list --category connectivity --severity warning --json
python netforge.py alerts summary --json
python netforge.py alerts show ALERT_ID
python netforge.py alerts acknowledge ALERT_ID
python netforge.py alerts rules
python netforge.py alerts rules download_rate_high --threshold 30000000 --consecutive 3 --cooldown 120
python netforge.py alerts rules dns_failures --disable
python netforge.py alerts history --limit 100 --status resolved --json
```

The `rules` command lists configured defaults. Select a rule ID to inspect it
or use `--enable`, `--disable`, `--threshold`, `--consecutive`, or `--cooldown`
to update its preferences. Thresholds for traffic rules are bytes per second;
for `traffic_spike`, the threshold is a multiplier over the measured session
mean. Changes are saved to `%USERPROFILE%\.netforge\config.json`.

All commands support `--json`. `alerts list`, `alerts history`, and
`alerts summary` explicitly identify current-process memory as their source.
`show` and `acknowledge` operate only on alerts retained by this process.

## Default rule set

| Rule | Evidence | Default behavior |
|---|---|---|
| `download_rate_high` | Measured per-interface download rate exceeds configured byte/s limit | Warning after 3 consecutive samples |
| `upload_rate_high` | Measured per-interface upload rate exceeds configured byte/s limit | Warning after 3 consecutive samples |
| `traffic_spike` | Combined measured rate is at least 3x the prior mean and at least 1 MB/s higher | Warning after 2 consecutive samples; requires 3 prior measurements |
| `interface_not_observed` | Interface absent from complete counter snapshots | Warning after 2 consecutive complete observations |
| `interface_detected` | Interface appears after an initial baseline | Informational |
| `errors_drops_increased` | Monitor reports increased OS error or discard counters | Warning after 2 consecutive events |
| `gateway_failures` | Gateway ICMP timeout or observed no-reply result | Warning after 3 consecutive checks |
| `dns_failures` | DNS timeout or observed resolver failure | Warning after 3 consecutive checks |
| `connectivity_changed` | Existing connectivity check changes observed status | Informational |
| `collector_failure` | Monitor reports collection errors | Warning after 3 consecutive samples |
| `samples_unavailable` | No traffic snapshot is available | Warning after 3 consecutive samples |
| `no_new_samples` | A later sample arrives after a gap above the configured cadence tolerance | Warning |
| `monitor_interrupted` | A monitor session reports cancellation | Warning |

Default traffic thresholds are 50,000,000 bytes/s download and 20,000,000
bytes/s upload. Each rule has a configurable cooldown. Defaults are intended
to be conservative; users should tune thresholds to the measured environment.

## Lifecycle and status

Alerts have `active`, `acknowledged`, and `resolved` states. Acknowledging
records that an operator has seen an alert; it does not resolve the condition.
The engine resolves an active condition only after observing evidence that it
has ended. Unknown or incomplete measurements break consecutive streaks but
do not count as a successful measurement and do not by themselves resolve an
active alert.

Equivalent active conditions update the existing alert and increase its
occurrence count. A resolved condition is subject to that rule's cooldown
before an equivalent new alert can be created. History is capped (1,000
records by default) and exists only in memory for the current process. The
rule configuration persists, but alert records and monitor history do not.

The foreground `monitor start` command invokes Alert Engine for each sample
and once when the session completes. Processing is synchronous and bounded to
local rule evaluation; failures are returned and shown without terminating
monitor collection. There is no background alert service or cross-process
`monitor stop`.

## Evidence and limitations

- Traffic thresholds use measured rates, not cumulative byte counters.
- A missing interface is described as not observed, not confirmed disconnected.
- Gateway ICMP non-response does not prove that the gateway or internet is
  unavailable; filtering and packet loss are possible.
- DNS and connectivity checks that were not run or were inconclusive do not
  count as successful or failed observations.
- Error and discard counter changes can be operationally relevant but are not
  proof of malicious activity.
- `info`, `warning`, and `critical` are operational severities. No built-in
  rule labels an event `critical`; users cannot configure a threat severity.
- Rule preferences are local JSON settings. Alert and event history is
  process-local and is not available after the command process exits.
