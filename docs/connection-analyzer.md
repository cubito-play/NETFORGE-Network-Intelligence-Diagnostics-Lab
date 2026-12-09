# Connection Analyzer

## Commands

```powershell
python netforge.py connections list
python netforge.py connections listening
python netforge.py connections process
python netforge.py connections process --pid 1234
python netforge.py connections stats
```

`list` supports combinable `--local-ip`, `--remote-ip`, `--local-port`,
`--remote-port`, `--pid`, `--process`, `--protocol` and `--state` filters.
`listening` shows TCP sockets in `LISTEN`. `process` groups all observed
connections by process when no selector is supplied, or displays connections
for `--pid` and/or `--name`. `stats` aggregates protocol, state, process and
listening endpoint counts.

All commands support `--json`. JSON output excludes the CLI banner and contains
machine-readable records and collection metadata. `list` and `process` support
`--limit` and `--offset`; the inventory reports the total matching count.

## Data availability

The source is `psutil.net_connections(kind="inet")`, which reports TCP and UDP
socket metadata, not packet contents. PID and process names can be unavailable
for protected processes or when a process exits during collection. These
records remain visible with a `process_info_status` and an inventory status of
`partial`; the tool does not guess process identities.

UDP sockets have no TCP state. Unconnected UDP sockets and listening TCP
sockets have no remote endpoint by design; this is distinguished from missing
or unavailable endpoint data. An empty inventory means no records were
observed by the collector, not that no network activity can exist outside the
sampled instant.

This module is strictly read-only. It does not close sockets, stop processes,
capture packets, or inspect traffic contents.
