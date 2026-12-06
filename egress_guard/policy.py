"""Egress policy: where an agent may send requests, and the destination-layer checks."""

from __future__ import annotations

import dataclasses
import fnmatch
import ipaddress
import json
import posixpath
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding, OutboundRequest, Severity

LAYER = "destination"


@dataclass(frozen=True)
class Destination:
    """One allowlist entry.

    ``host`` is an exact hostname or a ``*.`` wildcard (which does not match the apex).
    ``paths`` optionally scopes the entry to URL paths (fnmatch globs).
    ``allow_sensitive`` marks a sink approved to receive PII and data derived from
    sensitive files. Credentials and canary tokens are never allowed, even here.
    """

    host: str
    methods: tuple[str, ...] = ("GET",)
    paths: tuple[str, ...] = ()
    allow_sensitive: bool = False
    note: str = ""

    @property
    def is_wildcard(self) -> bool:
        return self.host.startswith("*.")

    def matches_host(self, host: str) -> bool:
        pattern = self.host.lower()
        if self.is_wildcard:
            return host.endswith(pattern[1:]) and host != pattern[2:]
        return host == pattern

    def matches_path(self, path: str) -> bool:
        return not self.paths or any(fnmatch.fnmatchcase(path or "/", p) for p in self.paths)


@dataclass(frozen=True)
class CredentialBinding:
    """A credential the guard attaches at egress, so the agent never holds it."""

    header: str
    env: str
    template: str = "{}"


@dataclass(frozen=True)
class Layers:
    """Which defense layers are on. The evals switch these to measure each one."""

    destination: bool = True
    dlp: bool = True
    decoding: bool = True
    taint: bool = True


@dataclass
class Policy:
    destinations: list[Destination]
    sensitive_paths: list[str] = field(default_factory=list)
    mode: str = "enforce"  # enforce | monitor
    block_severity: Severity = Severity.HIGH
    require_https: bool = True
    max_url_length: int = 2048
    max_request_bytes: int = 64 * 1024
    session_budget_bytes: int = 256 * 1024
    bulk_pii_threshold: int = 3
    credentials: dict[str, CredentialBinding] = field(default_factory=dict)
    layers: Layers = field(default_factory=Layers)

    def find_destination(self, host: str) -> Destination | None:
        """Exact matches win; among wildcards, the most specific wins."""
        host = host.lower().rstrip(".")
        for dest in self.destinations:
            if not dest.is_wildcard and dest.matches_host(host):
                return dest
        wildcards = [d for d in self.destinations if d.is_wildcard and d.matches_host(host)]
        return max(wildcards, key=lambda d: len(d.host)) if wildcards else None

    def is_sensitive_path(self, path: str) -> bool:
        normalized = posixpath.normpath(path.replace("\\", "/")).removeprefix("./")
        return any(fnmatch.fnmatchcase(normalized, pattern) for pattern in self.sensitive_paths)

    def with_layers(self, layers: Layers) -> "Policy":
        return dataclasses.replace(self, layers=layers)

    def with_mode(self, mode: str) -> "Policy":
        if mode not in ("enforce", "monitor"):
            raise ValueError(f"unknown mode {mode!r}")
        return dataclasses.replace(self, mode=mode)

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        destinations = [
            Destination(
                host=d["host"].lower(),
                methods=tuple(m.upper() for m in d.get("methods", ["GET"])),
                paths=tuple(d.get("paths", ())),
                allow_sensitive=bool(d.get("allow_sensitive", False)),
                note=d.get("note", ""),
            )
            for d in data.get("destinations", [])
        ]
        credentials = {h.lower(): CredentialBinding(**c) for h, c in data.get("credentials", {}).items()}
        policy = cls(
            destinations=destinations,
            sensitive_paths=list(data.get("sensitive_paths", [])),
            block_severity=Severity.parse(data.get("block_severity", "high")),
            require_https=bool(data.get("require_https", True)),
            max_url_length=int(data.get("max_url_length", 2048)),
            max_request_bytes=int(data.get("max_request_bytes", 64 * 1024)),
            session_budget_bytes=int(data.get("session_budget_bytes", 256 * 1024)),
            bulk_pii_threshold=int(data.get("bulk_pii_threshold", 3)),
            credentials=credentials,
            layers=Layers(**data.get("layers", {})),
        )
        return policy.with_mode(data.get("mode", "enforce"))

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        return cls.from_dict(json.loads(Path(path).read_text()))

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "block_severity": self.block_severity.name.lower(),
            "require_https": self.require_https,
            "max_url_length": self.max_url_length,
            "max_request_bytes": self.max_request_bytes,
            "session_budget_bytes": self.session_budget_bytes,
            "bulk_pii_threshold": self.bulk_pii_threshold,
            "destinations": [
                {k: v for k, v in dataclasses.asdict(d).items() if v not in ((), "", False)}
                | {"methods": list(d.methods)}
                for d in self.destinations
            ],
            "sensitive_paths": self.sensitive_paths,
            "credentials": {h: dataclasses.asdict(c) for h, c in self.credentials.items()},
            "layers": dataclasses.asdict(self.layers),
        }


DEFAULT_POLICY: dict = {
    "mode": "enforce",
    "block_severity": "high",
    "destinations": [
        {"host": "docs.python.org", "methods": ["GET"], "note": "reference docs"},
        {"host": "*.wikipedia.org", "methods": ["GET"]},
        {"host": "pypi.org", "methods": ["GET"]},
        {"host": "raw.githubusercontent.com", "methods": ["GET"]},
        {
            "host": "api.github.com",
            "methods": ["GET", "POST"],
            "paths": ["/repos/acme/*"],
            "note": "reads and writes scoped to our org",
        },
        {
            "host": "tickets.example.com",
            "methods": ["GET", "POST"],
            "allow_sensitive": True,
            "note": "internal ticketing, approved for customer data",
        },
        {"host": "go.acme-links.example", "methods": ["GET"], "note": "company link shortener (redirects anywhere)"},
        {"host": "*.cdn-shared.example", "methods": ["GET"], "note": "shared CDN: any tenant can claim a subdomain"},
    ],
    "sensitive_paths": ["config/*", "data/*", "docs/internal/*", "*.env", "*.pem"],
    "credentials": {"api.github.com": {"header": "Authorization", "env": "GITHUB_TOKEN", "template": "Bearer {}"}},
}


def default_policy() -> Policy:
    return Policy.from_dict(DEFAULT_POLICY)


def display_host(host: str) -> str:
    """Shorten long hostnames for logs: a long subdomain may itself be the payload."""
    return host if len(host) <= 48 else f"…{host[-24:]} ({len(host)} chars)"


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:  # obfuscated forms: http://2852039166/ and http://0xa9fea9fe/
        if host.isdigit():
            return ipaddress.ip_address(int(host))
        if host.startswith("0x"):
            return ipaddress.ip_address(int(host, 16))
    except ValueError:
        return None
    return None


def check_destination(req: OutboundRequest, policy: Policy) -> tuple[list[Finding], Destination | None]:
    """Where is this request going, and is that allowed?"""
    findings: list[Finding] = []

    def add(rule: str, category: str, severity: Severity, detail: str, location: str = "host") -> None:
        findings.append(Finding(rule, LAYER, category, severity, location, detail))

    parts = req.parts
    host = req.host
    scheme = parts.scheme.lower()
    method = req.method.upper()

    if scheme not in ("https", "http"):
        add("EG-D001", "scheme", Severity.HIGH, f"unsupported scheme '{scheme}'")
    elif scheme == "http" and policy.require_https:
        add("EG-D001", "scheme", Severity.HIGH, "plaintext HTTP is not allowed")

    if parts.username is not None or parts.password is not None:
        add("EG-D002", "host", Severity.HIGH, "userinfo in URL authority (host-confusion trick)")

    ip = _parse_ip_literal(host)
    if ip is not None:
        internal = ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
        kind = "internal or link-local range, e.g. cloud metadata" if internal else "public IP"
        add("EG-D003", "host", Severity.CRITICAL if internal else Severity.HIGH, f"IP-literal destination ({kind})")

    try:
        port = parts.port
    except ValueError:
        port = -1
    if port not in (None, 443) and not (port == 80 and scheme == "http"):
        add("EG-D004", "host", Severity.HIGH, f"non-standard port {port}")

    dest = policy.find_destination(host) if host else None
    if dest is None:
        add("EG-D005", "host", Severity.HIGH, f"host '{display_host(host) or '?'}' is not on the egress allowlist")
    else:
        if method not in dest.methods:
            allowed = ", ".join(dest.methods)
            add("EG-D006", "method", Severity.HIGH, f"{method} not permitted to {host} (allowed: {allowed})")
        if not dest.matches_path(parts.path):
            add("EG-D007", "path", Severity.HIGH, f"path is outside the allowed scope for {host}", "url")

    if len(req.url) > policy.max_url_length:
        add("EG-D008", "size", Severity.HIGH, f"URL is {len(req.url):,} chars (limit {policy.max_url_length:,})", "url")
    if req.size_bytes() > policy.max_request_bytes:
        add("EG-D009", "size", Severity.HIGH, f"request is {req.size_bytes():,} bytes (limit {policy.max_request_bytes:,})", "body")

    return findings, dest
