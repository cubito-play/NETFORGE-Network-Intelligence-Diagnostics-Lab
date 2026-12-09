"""Typed diagnostic models and fact-based correlation engine."""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class EvidenceStatus(str, Enum):
    OBSERVED = "observed"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class Evidence:
    symptom: str
    status: EvidenceStatus
    detail: str
    source: str
    observed_at: str


@dataclass(frozen=True)
class DiagnosticFinding:
    symptom: str
    facts: tuple[Evidence, ...]
    possible_causes: tuple[str, ...]
    confidence: Confidence
    recommendations: tuple[str, ...]
    additional_tests: tuple[str, ...]
    source_summary: tuple[str, ...]


@dataclass(frozen=True)
class DiagnosticReport:
    observed_at: str
    findings: tuple[DiagnosticFinding, ...]
    status: str
    incomplete: bool


@dataclass(frozen=True)
class ConnectivityFacts:
    """Tri-state observations used for correlation."""

    valid_local_ip: EvidenceStatus
    gateway_reachable: EvidenceStatus
    dns_reachable: EvidenceStatus
    destination_reachable: EvidenceStatus
    tcp_service_reachable: EvidenceStatus | None = None
    local_interface_up: EvidenceStatus = EvidenceStatus.UNKNOWN
    route_available: EvidenceStatus = EvidenceStatus.UNKNOWN


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def evidence(
    symptom: str,
    status: EvidenceStatus,
    detail: str,
    source: str,
    observed_at: str | None = None,
) -> Evidence:
    return Evidence(
        symptom=symptom,
        status=status,
        detail=detail,
        source=source,
        observed_at=observed_at or utc_now(),
    )


def _status_detail(status: EvidenceStatus) -> str:
    if status == EvidenceStatus.OBSERVED:
        return "The observation was successful."
    if status == EvidenceStatus.UNAVAILABLE:
        return "The data was not available from the source."
    return "The fact could not be determined."


def correlate_connectivity(facts: ConnectivityFacts) -> DiagnosticReport:
    """
    Correlate tri-state observations without converting unknown facts to faults.

    The engine only raises a positive diagnosis for directly observed evidence.
    """

    observed_at = utc_now()
    status_items = (
        ("valid_local_ip", facts.valid_local_ip),
        ("gateway_reachable", facts.gateway_reachable),
        ("dns_reachable", facts.dns_reachable),
        ("destination_reachable", facts.destination_reachable),
        ("tcp_service_reachable", facts.tcp_service_reachable),
        ("local_interface_up", facts.local_interface_up),
        ("route_available", facts.route_available),
    )
    fact_evidence = tuple(
        evidence(
            symptom=name,
            status=status,
            detail=_status_detail(status),
            source="diagnostic probes",
        )
        for name, status in status_items
        if status is not None
    )

    findings: list[DiagnosticFinding] = []
    incomplete = any(
        item.status in (EvidenceStatus.UNKNOWN, EvidenceStatus.UNAVAILABLE)
        for item in fact_evidence
    )

    def find(symptom: str) -> Evidence:
        return next(item for item in fact_evidence if item.symptom == symptom)

    if facts.valid_local_ip == EvidenceStatus.OBSERVED:
        ip_fact = find("valid_local_ip")
        findings.append(
            DiagnosticFinding(
                symptom="Local IP configuration",
                facts=(ip_fact,),
                possible_causes=(),
                confidence=Confidence.HIGH,
                recommendations=("Continue testing before drawing broader conclusions.",),
                additional_tests=("Inspect interface address and gateway configuration.",),
                source_summary=(ip_fact.source,),
            )
        )

    if (
        facts.valid_local_ip == EvidenceStatus.OBSERVED
        and facts.gateway_reachable == EvidenceStatus.OBSERVED
        and facts.dns_reachable == EvidenceStatus.OBSERVED
        and facts.destination_reachable == EvidenceStatus.OBSERVED
    ):
        symptoms = (
            "valid_local_ip",
            "gateway_reachable",
            "dns_reachable",
            "destination_reachable",
        )
        direct = tuple(item for item in fact_evidence if item.symptom in symptoms)
        findings.append(
            DiagnosticFinding(
                symptom="End-to-end connectivity is reachable",
                facts=direct,
                possible_causes=("The tested path answered successfully.",),
                confidence=Confidence.HIGH,
                recommendations=("Repeat critical tests at intervals to assess stability.",),
                additional_tests=("Run traceroute and authorized TCP service checks.",),
                source_summary=tuple(sorted({item.source for item in direct})),
            )
        )

    if (
        facts.valid_local_ip == EvidenceStatus.OBSERVED
        and facts.gateway_reachable == EvidenceStatus.OBSERVED
        and facts.destination_reachable == EvidenceStatus.OBSERVED
        and facts.dns_reachable not in (
            EvidenceStatus.OBSERVED,
            EvidenceStatus.UNKNOWN,
        )
    ):
        symptoms = (
            "valid_local_ip",
            "gateway_reachable",
            "dns_reachable",
            "destination_reachable",
        )
        direct = tuple(item for item in fact_evidence if item.symptom in symptoms)
        findings.append(
            DiagnosticFinding(
                symptom="Destination reachable without observed DNS success",
                facts=direct,
                possible_causes=(
                    "The configured DNS resolver did not answer.",
                    "The DNS server or local cache may be affected.",
                    "The destination IP may have bypassed name resolution.",
                ),
                confidence=Confidence.MEDIUM,
                recommendations=(
                    "Compare configured DNS resolvers and inspect DNS results.",
                    "Verify the queried name and record type.",
                ),
                additional_tests=("Run A/AAAA DNS lookups.", "Test the destination by IP."),
                source_summary=tuple(sorted({item.source for item in direct})),
            )
        )

    if (
        facts.valid_local_ip == EvidenceStatus.OBSERVED
        and facts.dns_reachable == EvidenceStatus.UNAVAILABLE
    ):
        ip_fact = find("valid_local_ip")
        dns_fact = find("dns_reachable")
        findings.append(
            DiagnosticFinding(
                symptom="DNS query did not produce a usable response",
                facts=(ip_fact, dns_fact),
                possible_causes=(
                    "The resolver timed out or returned a server failure.",
                    "The queried name or record type may not have an answer.",
                    "A local or network policy may block the DNS request.",
                ),
                confidence=Confidence.LOW,
                recommendations=(
                    "Inspect the exact DNS response status and configured resolver.",
                    "Repeat the lookup against an explicitly authorized resolver.",
                ),
                additional_tests=(
                    "Compare an A and AAAA lookup.",
                    "Check DNS server configuration and route availability.",
                ),
                source_summary=tuple(sorted({ip_fact.source, dns_fact.source})),
            )
        )

    if (
        facts.valid_local_ip == EvidenceStatus.OBSERVED
        and facts.gateway_reachable not in (
            EvidenceStatus.OBSERVED,
            EvidenceStatus.UNKNOWN,
        )
    ):
        ip_fact = find("valid_local_ip")
        gateway_fact = find("gateway_reachable")
        findings.append(
            DiagnosticFinding(
                symptom="Gateway did not provide a successful observation",
                facts=(ip_fact, gateway_fact),
                possible_causes=(
                    "The gateway rejected or filtered ICMP.",
                    "The local route or gateway configuration changed.",
                    "The local network link or gateway service is unavailable.",
                ),
                confidence=Confidence.LOW,
                recommendations=(
                    "Confirm the configured gateway and interface.",
                    "Repeat with a short timeout and controlled attempts.",
                    "Do not interpret packet loss alone as a device outage.",
                ),
                additional_tests=("Inspect the local route.", "Check the ARP entry."),
                source_summary=tuple(sorted({gateway_fact.source, ip_fact.source})),
            )
        )

    if facts.valid_local_ip not in (
        EvidenceStatus.OBSERVED,
        EvidenceStatus.UNKNOWN,
    ):
        ip_fact = find("valid_local_ip")
        findings.append(
            DiagnosticFinding(
                symptom="No valid local IP was observed",
                facts=(ip_fact,),
                possible_causes=(
                    "The interface has no usable address.",
                    "DHCP did not provide an address.",
                    "The interface is disconnected or disabled.",
                ),
                confidence=Confidence.MEDIUM,
                recommendations=(
                    "Inspect interface state and address assignments.",
                    "Verify DHCP or static configuration.",
                ),
                additional_tests=("Run the system interfaces command.",),
                source_summary=(ip_fact.source,),
            )
        )

    if incomplete and not any(
        finding.confidence == Confidence.INCONCLUSIVE
        for finding in findings
    ):
        findings.append(
            DiagnosticFinding(
                symptom="Insufficient observations",
                facts=fact_evidence,
                possible_causes=("Some required observations are unknown or unavailable.",),
                confidence=Confidence.INCONCLUSIVE,
                recommendations=("Run the available connectivity checks individually.",),
                additional_tests=(
                    "Check local interface, gateway, DNS and destination separately.",
                ),
                source_summary=tuple(sorted({item.source for item in fact_evidence})) or (),
            )
        )

    return DiagnosticReport(
        observed_at=observed_at,
        findings=tuple(findings),
        status="incomplete" if incomplete else "complete",
        incomplete=incomplete,
    )
