# NETFORGE Phase 2 Modules

## System Intelligence

Uses psutil for interfaces and Windows commands for DNS, DHCP and IPv4 routes.
Unavailable values are included in a dedicated warning list.

## Network Discovery

Uses the Windows ARP table and controlled ICMP probes. The maximum scan size
is /22 (1024 addresses), the subnet must be local/private/reserved, and
concurrency plus timeout are configurable. Not seeing a response means no
observation and is not interpreted as proof that a device is offline.

## IP Intelligence

Uses `ipaddress` only. It validates addresses, calculates networks, masks,
broadcast values and available hosts, checks membership and compares overlap
and containment.

## DNS Laboratory

Uses dnspython for A, AAAA, MX, NS, TXT, CNAME, SOA and PTR lookups. Status,
latency, source and per-server answers are returned separately. NXDOMAIN,
timeout, no-answer and DNS failures are reported without raising a fabricated
success.
