# Router Intelligence

Router Intelligence provides read-only observations about the machine's
configured default gateway. It reuses existing System Intelligence,
Connectivity Diagnostics, ARP/neighbor-cache, and local OUI data rather than
adding a second interface or route collector.

## Commands

```powershell
python netforge.py router profile
python netforge.py router profile --json
python netforge.py router diagnose --count 5 --timeout-ms 1000
python netforge.py router diagnose --json
python netforge.py router history --limit 50
python netforge.py router history --json
python netforge.py router compare --interval 1
python netforge.py router compare --interval 0 --json
```

- `profile` collects a gateway profile, including available addresses,
  associated interface, route, neighbor-cache MAC, OUI match, ICMP statistics,
  evidence, sources, and unavailable fields.
- `diagnose` adds the shared Diagnostic Engine's evidence-based report.
- `history` lists observations currently present in the in-memory store.
- `compare` compares the latest in-process observation with a new one. If the
  process has no earlier observation, it takes two fresh snapshots separated
  by `--interval`.

All commands support `--json`; JSON output has no Rich banner. `--count` and
`--timeout-ms` control bounded ICMP probes for `profile` and `diagnose`.
`compare` uses one ping per snapshot and a bounded timeout.

## Data interpretation

The gateway address and route/interface association come from System
Intelligence. IPv4 MAC addresses are read from the local Windows ARP cache;
IPv6 MAC addresses are read from the Windows IPv6 neighbor cache. Manufacturer
names are local OUI-table matches, not a network query. The OUI table is
limited, so an observed MAC may have an unknown manufacturer. An unavailable
MAC is distinct from an unknown OUI. The local adapter's MAC is never
substituted for the router's MAC.

ICMP replies establish only that replies were observed. A timeout or missing
reply does not prove that the gateway is unavailable because filtering, loss,
or device policy can suppress ICMP. Interface, MAC, or connectivity changes
are observations; they do not prove an attack or a cause.

## Storage and limitations

`ObservationStore` is the storage interface and
`InMemoryObservationStore` is the initial bounded implementation. It is
thread-safe but process-local and is discarded when the process exits.
Therefore a separate `history` invocation usually has no earlier data.
`compare` remains useful in a single CLI invocation by collecting two actual
snapshots; in a long-lived Python process it can compare against an earlier
observation. SQLite persistence, automated change monitoring, and a complete
router topology inventory are not implemented.

IPv6 route/interface association depends on Windows route output and available
interface-index names. The local OUI table does not cover every manufacturer.
The module does not authenticate to routers, change settings, capture traffic,
or attempt vulnerability exploitation.
