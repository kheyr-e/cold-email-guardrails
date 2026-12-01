"""Tiny DNS layer: a Resolver protocol (so everything is testable offline) and a dnspython backend."""

from __future__ import annotations

from typing import Protocol


class DNSLookupError(Exception):
    """Timeout, SERVFAIL or another failure. NXDOMAIN / no answer is NOT an error: it returns []."""


class Resolver(Protocol):
    def query(self, name: str, rtype: str) -> list[str]:
        """MX -> ["10 mx.example.com"], TXT -> ["v=spf1 ..."], others -> text of each record."""
        ...


class DnsPythonResolver:
    def __init__(self, timeout: float = 5.0) -> None:
        import dns.resolver  # imported here so the pure modules need no DNS library

        self._dns = dns
        self._r = dns.resolver.Resolver()
        self._r.lifetime = timeout

    def query(self, name: str, rtype: str) -> list[str]:
        try:
            ans = self._r.resolve(name, rtype)
        except (self._dns.resolver.NXDOMAIN, self._dns.resolver.NoAnswer):
            return []
        except Exception as e:  # noqa: BLE001 - timeouts, SERVFAIL, no nameservers
            raise DNSLookupError(f"{name} {rtype}: {type(e).__name__}") from e
        if rtype == "TXT":
            return ["".join(p.decode() for p in r.strings) for r in ans]
        if rtype == "MX":
            return [f"{r.preference} {str(r.exchange).rstrip('.')}" for r in ans]
        return [r.to_text() for r in ans]


class FakeResolver:
    """In-memory resolver for tests and examples: {(name, rtype): [records]} or an exception."""

    def __init__(self, records: dict[tuple[str, str], list[str] | Exception]) -> None:
        self.records = {(n.lower(), t.upper()): v for (n, t), v in records.items()}

    def query(self, name: str, rtype: str) -> list[str]:
        v = self.records.get((name.lower(), rtype.upper()), [])
        if isinstance(v, Exception):
            raise v
        return list(v)
