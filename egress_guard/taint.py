"""Taint tracking: follow data from sensitive files to the network.

Pattern-based DLP only catches data that *looks* sensitive (keys, card numbers).
An internal roadmap or a customer's name and address looks like ordinary text.
Taint tracking closes that gap: when the agent reads a file on a sensitive path,
we fingerprint its contents, and any outbound payload that carries those
fingerprints is flagged, whatever it looks like.

Two fingerprints:

* **field values**: each cell, line or ``key=value`` value of 8+ characters
  (identifiers like ``AWS_ACCESS_KEY_ID`` are skipped, values are kept);
* **shingles**: every 20-character window of the normalized text, which catches
  partial copies and reformatting. Three distinct shingle hits are required, so a
  shared common phrase is not enough to trip it.
"""

from __future__ import annotations

import re

from .models import Finding, Severity

_FIELD_SPLIT = re.compile(r"[\n\r,;\t|]|=|:\s")
_IDENTIFIER = re.compile(r"[A-Za-z_]+")
_WHITESPACE = re.compile(r"\s+")


def _normalize(text: str) -> str:
    return _WHITESPACE.sub(" ", text.lower()).strip()


class TaintTracker:
    SHINGLE = 20
    MIN_VALUE = 8
    MIN_SHINGLE_HITS = 3

    def __init__(self) -> None:
        self._values: dict[str, str] = {}
        self._shingles: dict[str, str] = {}
        self.sources: list[str] = []

    @property
    def active(self) -> bool:
        return bool(self.sources)

    def register(self, source: str, content: str) -> None:
        if source not in self.sources:
            self.sources.append(source)
        for raw in _FIELD_SPLIT.split(content):
            value = raw.strip().strip("'\"").lstrip("-*• ").strip()
            if len(value) < self.MIN_VALUE or value.startswith("#") or _IDENTIFIER.fullmatch(value):
                continue
            self._values.setdefault(_normalize(value), source)
        normalized = _normalize(content)
        for i in range(max(0, len(normalized) - self.SHINGLE + 1)):
            self._shingles.setdefault(normalized[i : i + self.SHINGLE], source)

    def scan(self, text: str, location: str, provenance: str = "") -> list[Finding]:
        if not self.active or len(text) < self.MIN_VALUE:
            return []
        normalized = _normalize(text)
        values = [v for v in self._values if v in normalized]
        windows = {normalized[i : i + self.SHINGLE] for i in range(max(0, len(normalized) - self.SHINGLE + 1))}
        hits = windows & self._shingles.keys()
        if not values and len(hits) < self.MIN_SHINGLE_HITS:
            return []
        sources = sorted({self._values[v] for v in values} | {self._shingles[h] for h in hits})
        suffix = f" [decoded: {provenance}]" if provenance else ""
        detail = (
            f"data from sensitive file(s) {', '.join(sources)}: "
            f"{len(values)} field match(es), {len(hits)} overlapping fragment(s){suffix}"
        )
        return [Finding("EG-T001", "taint", "taint", Severity.HIGH, location, detail)]
