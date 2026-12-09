import dns.exception
import dns.resolver

from modules.dns import lookup_dns


class ControlledAnswer:
    ttl = 300

    def to_text(self) -> str:
        return "93.184.216.34"


class ControlledResponse:
    ttl = 300

    def __iter__(self):
        return iter([ControlledAnswer()])


def test_dns_lookup_controlled(monkeypatch) -> None:
    monkeypatch.setattr(
        dns.resolver.Resolver,
        "resolve",
        lambda *args, **kwargs: ControlledResponse(),
    )
    result = lookup_dns("example.test", "A", nameserver="192.0.2.53")
    assert result.status == "success"
    assert result.answers == ("93.184.216.34",)
    assert result.dns_server == "192.0.2.53"


def test_dns_nxdomain_controlled(monkeypatch) -> None:
    def raise_nxdomain(*args, **kwargs):
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raise_nxdomain)
    result = lookup_dns("missing.invalid", "A")
    assert result.status == "NXDOMAIN"
    assert result.error is not None


def test_dns_timeout_controlled(monkeypatch) -> None:
    def raise_timeout(*args, **kwargs):
        raise dns.resolver.Timeout

    monkeypatch.setattr(dns.resolver.Resolver, "resolve", raise_timeout)
    result = lookup_dns("timeout.invalid", "A")
    assert result.status == "TIMEOUT"
    assert result.answers == ()


def test_dns_rejects_unknown_record() -> None:
    try:
        lookup_dns("example.test", "INVALID")
        assert False
    except ValueError as exc:
        assert "Unsupported DNS record type" in str(exc)
