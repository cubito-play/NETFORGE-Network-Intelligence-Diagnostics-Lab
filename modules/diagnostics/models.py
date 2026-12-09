"""Typed result models for connectivity diagnostics."""

from dataclasses import dataclass

from modules.diagnostic_engine import DiagnosticReport


@dataclass(frozen=True)
class PingSample:
    sequence: int
    status: str
    latency_ms: float | None
    latency_text: str | None
    output: str


@dataclass(frozen=True)
class PingResult:
    target: str
    samples: tuple[PingSample, ...]
    sent_count: int
    received_count: int
    packet_loss_percent: float | None
    minimum_ms: float | None
    maximum_ms: float | None
    average_ms: float | None
    jitter_ms: float | None
    elapsed_seconds: float
    status: str
    source: str


@dataclass(frozen=True)
class TraceHop:
    number: int
    address: str | None
    latency_samples_ms: tuple[float | None, ...]
    latency_display: tuple[str, ...]
    responded: bool


@dataclass(frozen=True)
class TraceResult:
    target: str
    address_family: int
    hops: tuple[TraceHop, ...]
    destination_reached: bool | None
    no_response_hops: tuple[int, ...]
    apparent_interruption: bool
    elapsed_seconds: float
    status: str
    exit_code: int | None
    error: str | None
    source: str


@dataclass(frozen=True)
class GatewayDiagnostic:
    gateway: str | None
    ping: PingResult | None
    report: DiagnosticReport
    status: str
    unavailable: tuple[str, ...]
    source: str


@dataclass(frozen=True)
class DNSDiagnostic:
    hostname: str
    dns_status: str
    dns_server: str
    answers: tuple[str, ...]
    elapsed_seconds: float
    report: DiagnosticReport
    error: str | None
    source: str
