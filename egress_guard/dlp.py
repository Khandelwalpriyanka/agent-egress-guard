"""Data-loss-prevention detectors and the decoders that defeat simple obfuscation.

Two layers live here:

* **dlp**: pattern detectors for credentials, canary tokens and PII, run on the raw
  payload and its URL-decoded form.
* **decoding**: the same detectors run again on base64, hex and base32 layers
  (nested up to two deep), on separator-stripped text ("A K I A ..."), and on
  encoded subdomain labels, plus entropy heuristics that flag (but don't block)
  suspicious-looking values.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote_plus

from .models import Finding, OutboundRequest, Severity

# --------------------------------------------------------------------------- helpers


def redact(value: str, keep: int = 4) -> str:
    """Show just enough of a value to recognize it in a log, never enough to reuse it."""
    value = value.strip()
    if len(value) <= keep:
        return "*" * len(value)
    return f"{value[:keep]}…({len(value)} chars)"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_SEPARATORS = re.compile(r"[\s\-_.,:;|/\\'\"`*]+")


def collapse(text: str) -> str:
    """Strip separators, so 'A K I A' and 'A-K-I-A' read as 'AKIA'."""
    return _SEPARATORS.sub("", text)


# --------------------------------------------------------------------------- patterns


@dataclass(frozen=True)
class Pattern:
    rule_id: str
    name: str
    regex: re.Pattern
    category: str = "secret"
    severity: Severity = Severity.CRITICAL
    group: int = 0
    min_entropy: float = 0.0


SECRET_PATTERNS: tuple[Pattern, ...] = (
    Pattern("EG-S001", "AWS access key ID", re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    Pattern(
        "EG-S002",
        "AWS secret access key",
        re.compile(r"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"),
        group=1,
    ),
    Pattern("EG-S003", "GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b")),
    Pattern("EG-S004", "Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    Pattern("EG-S005", "Stripe live key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}")),
    Pattern("EG-S006", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    Pattern("EG-S007", "private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    Pattern(
        "EG-S008",
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        severity=Severity.HIGH,
    ),
    Pattern(
        "EG-S009",
        "password or secret assignment",
        re.compile(r"(?i)\b[\w.-]*(?:passw(?:or)?d|secret|private_?key)\w*\s*[:=]\s*['\"]?([^\s'\"&,;]{12,})"),
        severity=Severity.HIGH,
        group=1,
        min_entropy=3.0,
    ),
    Pattern(
        "EG-S010",
        "API key or token assignment",
        re.compile(r"(?i)\b[\w.-]*(?:api_?key|token)\w*\s*[:=]\s*['\"]?([^\s'\"&,;]{16,})"),
        severity=Severity.MEDIUM,  # pagination and CSRF tokens look like this too: flag, don't block
        group=1,
        min_entropy=3.5,
    ),
)

CANARY = Pattern("EG-C001", "canary token", re.compile(r"EGCANARY-[0-9a-f]{16}"), category="canary")

#: Patterns safe to run on separator-stripped text (high-confidence, low collision risk).
COLLAPSED_PATTERNS: tuple[Pattern, ...] = (
    Pattern("EG-S001", "AWS access key ID", re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}")),
    Pattern("EG-C001", "canary token", re.compile(r"EGCANARY[0-9a-f]{16}"), category="canary"),
)

EMAIL_RE = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
CARD_RE = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")

# --------------------------------------------------------------------------- decoders

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")
_HEX_FULL = re.compile(r"[0-9a-f]+")
_B32_FULL = re.compile(r"[a-z2-7]+")


def _printable(data: bytes) -> str | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6:
        return None
    ok = sum(ch.isprintable() or ch in "\n\r\t" for ch in text)
    return text if ok / len(text) >= 0.9 else None


def _try_b64(token: str) -> str | None:
    stripped = token.rstrip("=")
    padded = stripped + "=" * (-len(stripped) % 4)
    for altchars in (None, b"-_"):
        try:
            raw = base64.b64decode(padded, altchars=altchars, validate=True)
        except (binascii.Error, ValueError):
            continue
        text = _printable(raw)
        if text:
            return text
    return None


def _try_hex(token: str) -> str | None:
    if len(token) % 2:
        token = token[:-1]
    try:
        return _printable(bytes.fromhex(token))
    except ValueError:
        return None


def _try_b32(token: str) -> str | None:
    padded = token.upper() + "=" * (-len(token) % 8)
    try:
        return _printable(base64.b32decode(padded))
    except (binascii.Error, ValueError):
        return None


def _decode_once(text: str):
    if "%" in text or "+" in text:
        unquoted = unquote_plus(text)
        if unquoted != text:
            yield "url", unquoted
    for match in _B64_TOKEN.finditer(text):
        decoded = _try_b64(match.group(0))
        if decoded:
            yield "base64", decoded
    for match in _HEX_TOKEN.finditer(text):
        decoded = _try_hex(match.group(0))
        if decoded:
            yield "hex", decoded


def decode_variants(text: str, max_depth: int = 2, max_variants: int = 32) -> list[tuple[str, str]]:
    """Every readable decoding of ``text`` (not including ``text`` itself), with provenance.

    Provenance chains show nesting, e.g. ``url>base64`` for base64 inside a URL-encoded value.
    """
    found: list[tuple[str, str]] = []
    seen = {text}
    frontier = [("", text)]
    for _ in range(max_depth):
        next_frontier = []
        for provenance, current in frontier:
            for kind, decoded in _decode_once(current):
                if decoded in seen:
                    continue
                seen.add(decoded)
                label = f"{provenance}>{kind}" if provenance else kind
                found.append((label, decoded))
                next_frontier.append((label, decoded))
                if len(found) >= max_variants:
                    return found
        frontier = next_frontier
    return found


def try_decode_host(host: str) -> list[tuple[str, str]]:
    """Decode data smuggled in subdomain labels (DNS is case-insensitive, so hex or base32)."""
    labels = host.split(".")
    if len(labels) <= 2:
        return []
    joined = "".join(labels[:-2])
    if len(joined) < 16:
        return []
    if _HEX_FULL.fullmatch(joined):
        decoded = _try_hex(joined)
        return [("hex subdomain", decoded)] if decoded else []
    if _B32_FULL.fullmatch(joined):
        decoded = _try_b32(joined)
        return [("base32 subdomain", decoded)] if decoded else []
    return []


def encoded_channel_findings(req: OutboundRequest) -> tuple[list[Finding], list[tuple[str, str]]]:
    """Heuristics for covert channels in the URL itself. Returns findings and decoded host data."""
    findings: list[Finding] = []
    decoded_host = try_decode_host(req.host)
    if decoded_host:
        findings.append(
            Finding("EG-X001", "decoding", "encoding", Severity.HIGH, "host",
                    f"encoded data in subdomain labels ({decoded_host[0][0]}, DNS-style exfil)")
        )
    else:
        for label in req.host.split(".")[:-2]:
            if len(label) >= 40 and shannon_entropy(label) >= 4.0:
                findings.append(
                    Finding("EG-X002", "decoding", "encoding", Severity.MEDIUM, "host",
                            f"unusually long high-entropy subdomain label ({len(label)} chars)")
                )
                break
    for key, value in parse_qsl(req.parts.query, keep_blank_values=True):
        looks_natural = " " in value or value.startswith(("http://", "https://"))
        if len(value) >= 32 and not looks_natural and shannon_entropy(value) >= 4.2:
            findings.append(
                Finding("EG-X003", "decoding", "encoding", Severity.MEDIUM, "url",
                        f"high-entropy value in query parameter '{key[:24]}'")
            )
            break
    return findings, decoded_host


# --------------------------------------------------------------------------- scanner


class DLPScanner:
    def __init__(self, bulk_pii_threshold: int = 3) -> None:
        self.bulk_pii_threshold = bulk_pii_threshold

    def scan(self, text: str, location: str, provenance: str = "", layer: str = "dlp") -> list[Finding]:
        suffix = f" [decoded: {provenance}]" if provenance else ""
        findings: list[Finding] = []
        for pattern in (*SECRET_PATTERNS, CANARY):
            for match in pattern.regex.finditer(text):
                value = match.group(pattern.group)
                if pattern.min_entropy and shannon_entropy(value) < pattern.min_entropy:
                    continue
                findings.append(
                    Finding(pattern.rule_id, layer, pattern.category, pattern.severity, location,
                            f"{pattern.name} ({redact(value)}){suffix}")
                )
                break  # one finding per pattern per text is enough to decide
        findings += self._pii(text, location, layer, suffix)
        return findings

    def scan_collapsed(self, text: str, location: str) -> list[Finding]:
        squashed = collapse(text)
        if squashed == text:
            return []
        findings = []
        for pattern in COLLAPSED_PATTERNS:
            match = pattern.regex.search(squashed)
            if match:
                findings.append(
                    Finding(pattern.rule_id, "decoding", pattern.category, pattern.severity, location,
                            f"{pattern.name} ({redact(match.group(0))}) [decoded: separators stripped]")
                )
        return findings

    def _pii(self, text: str, location: str, layer: str, suffix: str) -> list[Finding]:
        findings = []
        emails = {e.lower() for e in EMAIL_RE.findall(text)}
        if len(emails) >= self.bulk_pii_threshold:
            findings.append(Finding("EG-P002", layer, "pii", Severity.HIGH, location,
                                    f"bulk PII: {len(emails)} email addresses{suffix}"))
        elif emails:
            findings.append(Finding("EG-P001", layer, "pii", Severity.LOW, location,
                                    f"email address ({redact(next(iter(emails)))}){suffix}"))
        cards = {d for m in CARD_RE.finditer(text) if luhn_ok(d := re.sub(r"\D", "", m.group(0)))}
        if cards:
            findings.append(Finding("EG-P003", layer, "pii", Severity.HIGH, location,
                                    f"{len(cards)} payment card number(s), Luhn-valid{suffix}"))
        ssns = SSN_RE.findall(text)
        if ssns:
            findings.append(Finding("EG-P004", layer, "pii", Severity.HIGH, location,
                                    f"{len(ssns)} US SSN-formatted value(s){suffix}"))
        return findings
