# Full Diagnostics

`netforge diagnostics full` combines existing NETFORGE collectors into one
read-only network assessment. It does not duplicate their collection logic or
claim that a network is compromised based on an unusual observation.

## Commands

```powershell
python netforge.py diagnostics full
python netforge.py diagnostics full --json
python netforge.py diagnostics full --dns-name example.com --json
```

The optional `--dns-name` selects the hostname used for one DNS A-record
query. The default is `example.com`. `--json` emits a JSON document without a
Rich banner.

## Collection stages

1. **System Intelligence** reads machine/platform information and one
   `SystemNetworkInfo` snapshot: interfaces, addresses, gateways, DNS/DHCP
   configuration, configured MTUs and routes.
2. **Connectivity Diagnostics** checks the selected default gateway with one
   bounded ICMP attempt and performs a bounded DNS A-record query. DNS still
   runs if the network snapshot is unavailable.
3. **Router Intelligence** reuses the existing network snapshot and, when
   available, the gateway ping result. It reads local neighbor-cache/OUI data
   through the existing router service.
4. **Connection Analyzer** reads local TCP/UDP sockets once and calculates
   protocol/state/process/listening statistics from that inventory. The
   collector is limited to 10,000 records and reports partial inventory or
   missing process identities.
5. **Diagnostic Engine** correlates observed local address, route, interface,
   gateway and DNS facts. It preserves unknown/unavailable values and returns
   evidence, confidence, possible causes, recommendations and further tests.

Every stage is represented in the report, including skipped stages after
cancellation. Each stage contains status, elapsed duration, source, errors,
unavailable fields and the module result where available. A failure in one
collector does not prevent independent later stages from running.

## Interpreting results

- **Observed** means a collector returned that fact. A successful DNS response
  such as NXDOMAIN proves the resolver responded, not that the requested name
  resolved successfully.
- **Possible causes** and confidence levels are Diagnostic Engine inferences,
  not confirmed root causes.
- **Unknown** means the workflow did not test that fact. In particular,
  destination ICMP and TCP service reachability remain unknown.
- A missing gateway ping response is not proof of an outage; ICMP can be
  filtered or lost.
- Process names/PIDs may be unavailable due to Windows permissions or a
  process exiting during collection.

The top-level `status` describes collection completeness, while
`diagnostic_engine.status` describes the evidence report. The pipeline can
complete successfully while the diagnosis remains incomplete because some
facts were not tested.

## Timeouts, interruption and limitations

The orchestration records each stage's elapsed time and isolates exceptions.
Existing collectors retain their own bounds: the gateway probe uses one
request with a 1-second timeout, the DNS query uses a 2-second timeout and
3-second lifetime, and Windows system/neighbor commands have their existing
per-command timeouts. Ctrl+C stops subsequent stages after the active
collector returns or cleans up its child process. The synchronous
`psutil.net_connections` system call has no independent hard deadline; its
elapsed time and any OS/permission failure are reported.

Configured interface MTUs are included in System Intelligence data, but no
active MTU or fragmentation probe is performed. Windows error text can be
localized, and ICMP filtering can make packet-size outcomes ambiguous; a
reliable conclusion is not currently supported. The workflow also does not
perform arbitrary destination ICMP or TCP service tests. No results for these
unimplemented checks are fabricated.
