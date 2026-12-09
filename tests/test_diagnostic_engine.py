from modules.diagnostic_engine import (
    Confidence,
    ConnectivityFacts,
    EvidenceStatus,
    correlate_connectivity,
)


def test_full_connectivity_success_is_high_confidence() -> None:
    report = correlate_connectivity(
        ConnectivityFacts(
            valid_local_ip=EvidenceStatus.OBSERVED,
            gateway_reachable=EvidenceStatus.OBSERVED,
            dns_reachable=EvidenceStatus.OBSERVED,
            destination_reachable=EvidenceStatus.OBSERVED,
            local_interface_up=EvidenceStatus.OBSERVED,
            route_available=EvidenceStatus.OBSERVED,
        )
    )
    assert not report.incomplete
    assert any(
        finding.confidence == Confidence.HIGH
        and finding.symptom == "End-to-end connectivity is reachable"
        for finding in report.findings
    )


def test_unknown_gateway_remains_inconclusive() -> None:
    report = correlate_connectivity(
        ConnectivityFacts(
            valid_local_ip=EvidenceStatus.OBSERVED,
            gateway_reachable=EvidenceStatus.UNKNOWN,
            dns_reachable=EvidenceStatus.UNKNOWN,
            destination_reachable=EvidenceStatus.UNKNOWN,
        )
    )
    assert report.incomplete
    assert any(
        finding.confidence == Confidence.INCONCLUSIVE
        for finding in report.findings
    )


def test_gateway_unavailable_is_not_definitive() -> None:
    report = correlate_connectivity(
        ConnectivityFacts(
            valid_local_ip=EvidenceStatus.OBSERVED,
            gateway_reachable=EvidenceStatus.UNAVAILABLE,
            dns_reachable=EvidenceStatus.OBSERVED,
            destination_reachable=EvidenceStatus.UNKNOWN,
        )
    )
    finding = next(
        item
        for item in report.findings
        if item.symptom == "Gateway did not provide a successful observation"
    )
    assert finding.confidence == Confidence.LOW
    assert "Do not interpret packet loss alone" in finding.recommendations[2]


def test_missing_local_ip_is_reported() -> None:
    report = correlate_connectivity(
        ConnectivityFacts(
            valid_local_ip=EvidenceStatus.UNAVAILABLE,
            gateway_reachable=EvidenceStatus.UNKNOWN,
            dns_reachable=EvidenceStatus.UNKNOWN,
            destination_reachable=EvidenceStatus.UNKNOWN,
        )
    )
    assert report.incomplete
    assert any(
        finding.symptom == "No valid local IP was observed"
        for finding in report.findings
    )


def test_dns_unavailable_lists_possible_causes() -> None:
    report = correlate_connectivity(
        ConnectivityFacts(
            valid_local_ip=EvidenceStatus.OBSERVED,
            gateway_reachable=EvidenceStatus.UNKNOWN,
            dns_reachable=EvidenceStatus.UNAVAILABLE,
            destination_reachable=EvidenceStatus.UNKNOWN,
        )
    )
    finding = next(
        item
        for item in report.findings
        if item.symptom == "DNS query did not produce a usable response"
    )
    assert finding.confidence == Confidence.LOW
    assert finding.facts[1].status == EvidenceStatus.UNAVAILABLE
