"""DNS laboratory using dnspython."""

from dataclasses import dataclass
from datetime import datetime, timezone
import socket
import time

import dns.exception
import dns.resolver
from dns.resolver import NXDOMAIN, NoAnswer, Timeout


@dataclass(frozen=True)
class DNSAnswer:
    record_type: str
    values: tuple[str, ...]
    ttl: int | None


@dataclass(frozen=True)
class DNSLookupResult:
    hostname: str
    record_type: str
    answers: tuple[str, ...]
    dns_server: str
    elapsed_seconds: float
    status: str
    error: str | None
    observed_at: str
    source: str


SUPPORTED_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "PTR")


def _server_address(resolver: dns.resolver.Resolver) -> str:
    nameserver = resolver.nameservers[0] if resolver.nameservers else "system default"
    if isinstance(nameserver, (bytes, bytearray)):
        return nameserver.decode("utf-8", errors="replace")
    return str(nameserver)


def lookup_dns(
    hostname: str,
    record_type: str = "A",
    nameserver: str | None = None,
    timeout: float = 3.0,
    lifetime: float = 5.0,
) -> DNSLookupResult:
    record_type = record_type.upper()
    if record_type not in SUPPORTED_TYPES:
        raise ValueError(
            f"Unsupported DNS record type '{record_type}'. "
            f"Use one of: {', '.join(SUPPORTED_TYPES)}"
        )
    if timeout <= 0 or lifetime <= 0:
        raise ValueError("DNS timeout and lifetime must be greater than zero.")

    resolver = dns.resolver.Resolver(configure=nameserver is None)
    if nameserver:
        resolver.nameservers = [nameserver]
    resolver.timeout = timeout
    resolver.lifetime = lifetime

    started = time.perf_counter()
    status = "success"
    error: str | None = None
    answers: list[str] = []
    try:
        response = resolver.resolve(hostname, record_type, raise_on_no_answer=True)
        if hasattr(response, "ttl"):
            _ = response.ttl
        for record in response:
            text = record.to_text().rstrip(".")
            answers.append(text)
    except NXDOMAIN:
        status = "NXDOMAIN"
        error = f"The name '{hostname}' does not exist in DNS."
    except Timeout:
        status = "TIMEOUT"
        error = "The DNS server did not respond before the timeout."
    except dns.resolver.NoNameservers as exc:
        status = "SERVFAIL"
        error = f"DNS server returned no usable answer: {exc}"
    except NoAnswer:
        status = "NO_ANSWER"
        error = f"No {record_type} records were returned."
    except dns.exception.DNSException as exc:
        status = "DNS_ERROR"
        error = str(exc)
    except (OSError, socket.gaierror) as exc:
        status = "SYSTEM_ERROR"
        error = str(exc)

    elapsed = round(time.perf_counter() - started, 4)
    observed_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return DNSLookupResult(
        hostname=hostname,
        record_type=record_type,
        answers=tuple(answers),
        dns_server=nameserver or _server_address(resolver),
        elapsed_seconds=elapsed,
        status=status,
        error=error,
        observed_at=observed_at,
        source="dnspython",
    )


def compare_dns_servers(
    hostname: str,
    record_type: str,
    nameservers: tuple[str, ...],
    timeout: float = 3.0,
    lifetime: float = 5.0,
) -> tuple[DNSLookupResult, ...]:
    if not nameservers:
        raise ValueError("At least one DNS server is required.")
    return tuple(
        lookup_dns(
            hostname=hostname,
            record_type=record_type,
            nameserver=nameserver,
            timeout=timeout,
            lifetime=lifetime,
        )
        for nameserver in nameservers
    )
