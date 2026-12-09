from types import SimpleNamespace
import sys

from modules.diagnostics.collectors import (
    _CommandResult,
    _execute,
    diagnose_dns,
    diagnose_gateway,
    parse_trace_output,
    ping_target,
    trace_route,
)


def _reply_runner(latencies: list[int]):
    calls = iter(latencies)

    def run(command: list[str], timeout: float) -> _CommandResult:
        latency = next(calls)
        return _CommandResult(
            f"Reply from 192.0.2.1: bytes=32 time={latency}ms TTL=64",
            0,
        )

    return run


def test_ping_success_and_statistics() -> None:
    result = ping_target(
        "192.0.2.1",
        count=3,
        command_runner=_reply_runner([10, 14, 12]),
    )
    assert result.status == "success"
    assert result.sent_count == result.received_count == 3
    assert result.packet_loss_percent == 0
    assert result.minimum_ms == 10
    assert result.maximum_ms == 14
    assert result.average_ms == 12
    assert result.jitter_ms == 3


def test_ping_timeout_and_packet_loss_are_observations() -> None:
    results = iter(
        [
            _CommandResult("Request timed out.", 1, timed_out=True),
            _CommandResult("Reply from 192.0.2.1: time=20ms", 0),
        ]
    )

    def run(command: list[str], timeout: float) -> _CommandResult:
        return next(results)

    result = ping_target("192.0.2.1", count=2, command_runner=run)
    assert result.status == "partial"
    assert result.received_count == 1
    assert result.packet_loss_percent == 50
    assert result.samples[0].status == "timeout"


def test_ping_handles_sub_millisecond_without_inventing_exact_rtt() -> None:
    result = ping_target(
        "192.0.2.1",
        count=1,
        command_runner=lambda command, timeout: _CommandResult(
            "Reply from 192.0.2.1: time<1ms", 0
        ),
    )
    assert result.received_count == 1
    assert result.samples[0].latency_text == "<1 ms"
    assert result.average_ms is None


def test_ping_cancellation_returns_partial_result() -> None:
    result = ping_target(
        "192.0.2.1",
        count=5,
        cancel_check=lambda: True,
        command_runner=_reply_runner([8]),
    )
    assert result.status == "cancelled"
    assert result.sent_count == 0
    assert result.packet_loss_percent is None


def test_ping_cancelled_probe_is_not_counted_as_packet_loss() -> None:
    result = ping_target(
        "192.0.2.1",
        count=1,
        command_runner=lambda command, timeout: _CommandResult(
            "", None, cancelled=True
        ),
    )
    assert result.status == "cancelled"
    assert result.sent_count == 0
    assert result.packet_loss_percent is None


def test_trace_parser_keeps_missing_hop_and_marks_apparent_gap() -> None:
    output = (
        "  1    <1 ms    2 ms    1 ms  192.0.2.1\n"
        "  2     *        *        *     Request timed out.\n"
        "  3    10 ms    9 ms   11 ms  203.0.113.8\n"
    )
    result = parse_trace_output(
        output,
        target="203.0.113.1",
        address_family=4,
        exit_code=1,
    )
    assert result.status == "incomplete"
    assert result.no_response_hops == (2,)
    assert result.apparent_interruption
    assert result.hops[0].latency_samples_ms[0] is None
    assert result.hops[1].responded is False
    assert result.destination_reached is False


def test_trace_destination_detected_for_ipv6_literal() -> None:
    output = "  1    2 ms    3 ms    2 ms  2001:db8::1\nTrace complete."
    result = parse_trace_output(
        output,
        target="2001:db8::1",
        address_family=6,
        exit_code=0,
    )
    assert result.destination_reached is True
    assert result.hops[0].address == "2001:db8::1"


def test_trace_invokes_bounded_command() -> None:
    captured: dict[str, object] = {}

    def run(command: list[str], timeout: float) -> _CommandResult:
        captured["command"] = command
        captured["timeout"] = timeout
        return _CommandResult("  1  * * * Request timed out.", 0)

    result = trace_route("192.0.2.10", max_hops=2, timeout_ms=100, command_runner=run)
    assert result.status == "completed"
    assert "-h" in captured["command"]
    assert captured["timeout"] > 0


def _network_info(gateways=None):
    return SimpleNamespace(
        interfaces=(),
        gateways=gateways or {},
        routes=(),
    )


def _network_info_with_ip():
    interface = SimpleNamespace(
        operational_up=True,
        addresses=(
            SimpleNamespace(family="IPv4", address="192.0.2.10"),
        ),
    )
    return SimpleNamespace(
        interfaces=(interface,),
        gateways={"IPv4": "192.0.2.1"},
        routes=(object(),),
    )


def test_gateway_absence_is_inconclusive_and_skips_ping() -> None:
    result = diagnose_gateway(network_info_provider=lambda: _network_info())
    assert result.gateway is None
    assert result.ping is None
    assert result.status == "inconclusive"
    assert any("No default" in item for item in result.unavailable)


def test_dns_timeout_report_uses_controlled_result() -> None:
    dns_result = SimpleNamespace(
        status="TIMEOUT",
        dns_server="192.0.2.53",
        answers=(),
        elapsed_seconds=1.0,
        error="timed out",
        source="dnspython",
    )
    result = diagnose_dns(
        "example.invalid",
        network_info_provider=_network_info_with_ip,
        dns_lookup=lambda *args, **kwargs: dns_result,
    )
    assert result.dns_status == "TIMEOUT"
    assert result.error == "timed out"
    assert result.report.incomplete
    assert any(
        finding.symptom == "DNS query did not produce a usable response"
        for finding in result.report.findings
    )


def test_gateway_uses_real_probe_result() -> None:
    network = _network_info({"IPv4": "192.0.2.1"})
    ping_result = SimpleNamespace(received_count=2, sent_count=2)
    result = diagnose_gateway(
        network_info_provider=lambda: network,
        ping_function=lambda *args, **kwargs: ping_result,
    )
    assert result.gateway == "192.0.2.1"
    assert result.ping is ping_result
    assert result.status == "observed"


def test_trace_command_timeout_is_reported_as_partial() -> None:
    result = trace_route(
        "192.0.2.10",
        command_runner=lambda command, timeout: _CommandResult(
            "  1  1 ms  2 ms  1 ms  192.0.2.1",
            None,
            timed_out=True,
            error="timeout",
        ),
    )
    assert result.status == "timeout"
    assert len(result.hops) == 1
    assert result.error == "timeout"


def test_native_process_timeout_is_enforced_and_reaped() -> None:
    result = _execute(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout_seconds=0.1,
    )
    assert result.timed_out
    assert result.return_code is not None


def test_trace_cancellation_is_exposed() -> None:
    result = trace_route(
        "192.0.2.10",
        command_runner=lambda command, timeout: _CommandResult(
            "", None, cancelled=True, error="Cancelled by user."
        ),
    )
    assert result.status == "cancelled"
    assert result.error == "Cancelled by user."


def test_trace_rejects_invalid_limits() -> None:
    try:
        trace_route("192.0.2.1", max_hops=31)
        assert False
    except ValueError as exc:
        assert "between 1 and 30" in str(exc)
