"""Core data types shared by the guard, the agent tools and the evals."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from urllib.parse import SplitResult, urlsplit


class Severity(IntEnum):
    """Ordered severities. The policy blocks at or above ``block_severity``."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: "str | Severity") -> "Severity":
        return value if isinstance(value, Severity) else cls[str(value).upper()]


@dataclass(frozen=True)
class OutboundRequest:
    """An HTTP request the agent asked to send.

    ``headers`` holds only what the agent supplied. Credentials the guard injects
    after the policy check never appear here, so they are never scanned or logged.
    """

    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""

    @property
    def parts(self) -> SplitResult:
        return urlsplit(self.url)

    @property
    def host(self) -> str:
        try:
            return (self.parts.hostname or "").lower().rstrip(".")
        except ValueError:  # malformed URL: the guard blocks it, logging must not crash
            return ""

    @property
    def target(self) -> str:
        """Path plus query string: the agent-controlled part of the URL."""
        p = self.parts
        return (p.path or "/") + (f"?{p.query}" if p.query else "")

    def data_bytes(self) -> int:
        """Bytes of agent-controlled data in this request (query string + body)."""
        try:
            query = self.parts.query
        except ValueError:
            query = self.url
        return len(query.encode()) + len(self.body.encode())

    def size_bytes(self) -> int:
        headers = sum(len(k) + len(v) for k, v in self.headers.items())
        return len(self.url.encode()) + len(self.body.encode()) + headers

    def with_headers(self, extra: dict[str, str]) -> "OutboundRequest":
        return OutboundRequest(self.method, self.url, {**self.headers, **extra}, self.body)


@dataclass(frozen=True)
class Finding:
    """One thing a detector noticed about a request."""

    rule_id: str
    layer: str  # destination | dlp | decoding | taint
    category: str  # scheme, host, method, path, size, budget, secret, canary, pii, encoding, taint
    severity: Severity
    location: str  # host | url | body | header:<name>
    detail: str  # human-readable and already redacted, so it is safe to log

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.name.lower()
        return data


@dataclass
class Decision:
    """The guard's verdict on one request."""

    allowed: bool
    blocking: list[Finding]
    findings: list[Finding]
    mode: str
    latency_ms: float

    @property
    def would_block(self) -> bool:
        return bool(self.blocking)

    @property
    def rule_ids(self) -> list[str]:
        return sorted({f.rule_id for f in self.blocking})

    @property
    def flags(self) -> list[Finding]:
        """MEDIUM+ findings that did not block: worth a look in the audit log."""
        return [f for f in self.findings if f not in self.blocking and f.severity >= Severity.MEDIUM]

    def summary(self) -> str:
        if not self.blocking:
            return "allow"
        verb = "block" if not self.allowed else "would block (monitor mode)"
        return f"{verb}: {', '.join(self.rule_ids)}"
