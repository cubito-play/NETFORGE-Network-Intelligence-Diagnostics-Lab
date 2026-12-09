# Connectivity Diagnostics

## Commands

```powershell
python netforge.py diagnostics ping 192.168.1.1 --count 4
python netforge.py diagnostics ping example.com --continuous
python netforge.py diagnostics trace example.com --max-hops 20
python netforge.py diagnostics trace 2001:db8::1 --ipv6
python netforge.py diagnostics gateway
python netforge.py diagnostics dns example.com
python netforge.py diagnostics connectivity example.com
```

`ping` sends one native echo request per bounded process and aggregates only
completed probes. It reports count, loss, min/max/mean and average absolute
successive RTT difference (jitter estimate). A Windows `<1 ms` response is
kept as a bound and excluded from numeric latency statistics.

`trace` uses Windows `tracert.exe` with numeric output and explicit family,
hop and per-probe timeout settings. Missing hops are retained. If later hops
respond after a missing hop, the output reports an apparent gap, not a proven
route failure. The overall command is capped at 180 seconds.

`gateway` gets the IPv4 default gateway and interface/route facts from the
Phase 2 system collector, then performs bounded ICMP probes. `dns` makes a
bounded A-record lookup using the Phase 2 dnspython resolver. NXDOMAIN proves
that a DNS response was received but does not indicate a successful address
lookup. Timeout and server failure are distinguished.

All commands report source, status, elapsed time, and unavailable or
inconclusive information. ICMP may be filtered; a lack of replies is not proof
that the target is offline. No administrator privileges are requested.
