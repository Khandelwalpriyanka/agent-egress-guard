"""EgressGuard: the decision point every agent network call passes through."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote_plus

from .dlp import DLPScanner, decode_variants, encoded_channel_findings, try_decode_host
from .models import Decision, Finding, OutboundRequest, Severity
from .policy import Destination, Policy, check_destination, default_policy, display_host
from .taint import TaintTracker

#: Finding categories that a destination marked ``allow_sensitive`` may receive.
#: Credentials and canaries are never exempt: they don't leave, even to trusted sinks.
EXEMPT_AT_SENSITIVE_SINKS = frozenset({"pii", "taint"})


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """One finding per (rule, location). The first one wins, so raw beats decoded."""
    seen: set[tuple[str, str]] = set()
    out = []
    for f in findings:
        key = (f.rule_id, f.location)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


class EgressGuard:
    """Checks outbound requests against a policy. One instance per agent session."""

    def __init__(self, policy: Policy | None = None, audit_path: str | Path | None = None) -> None:
        self.policy = policy or default_policy()
        self.dlp = DLPScanner(self.policy.bulk_pii_threshold)
        self.taint = TaintTracker()
        self.session_bytes = 0
        self.audit: list[dict] = []
        self._audit_path = Path(audit_path) if audit_path else None

    # ------------------------------------------------------------------ lineage

    def register_read(self, path: str, content: str) -> bool:
        """Call when the agent reads a file. Returns True if it became a taint source."""
        if not self.policy.layers.taint or not self.policy.is_sensitive_path(path):
            return False
        self.taint.register(path, content)
        self._log({"event": "taint_source", "path": path, "bytes": len(content.encode())})
        return True

    # ------------------------------------------------------------------ decision

    def check(self, req: OutboundRequest) -> Decision:
        start = time.perf_counter()
        policy, layers = self.policy, self.policy.layers
        try:
            req.parts.hostname  # noqa: B018 - force URL parsing
        except ValueError:
            bad = Finding("EG-D000", "destination", "url", Severity.CRITICAL, "url", "malformed URL")
            return self._decide(req, [bad], None, start)

        findings: list[Finding] = []
        if layers.destination:
            dest_findings, dest = check_destination(req, policy)
            findings += dest_findings
        else:
            dest = policy.find_destination(req.host)

        payloads = self._payloads(req)
        items: list[tuple[str, str, str, str]] = [(loc, "", text, "dlp") for loc, text in payloads]
        items += [(loc, "url", u, "dlp") for loc, text in payloads if (u := unquote_plus(text)) != text]
        if layers.decoding:
            for loc, text in payloads:
                items += [(loc, prov, t, "decoding") for prov, t in decode_variants(text) if prov != "url"]
            if layers.dlp:
                heuristics, decoded_host = encoded_channel_findings(req)
                findings += heuristics
            else:
                decoded_host = try_decode_host(req.host)
            items += [("host", prov, t, "decoding") for prov, t in decoded_host]

        if layers.dlp:
            for loc, prov, text, layer in items:
                findings += self.dlp.scan(text, loc, prov, layer)
            if layers.decoding:
                for loc, text in payloads:
                    findings += self.dlp.scan_collapsed(text, loc)
        if layers.taint:
            for loc, prov, text, _layer in items:
                findings += self.taint.scan(text, loc, prov)

        findings = _dedupe(findings)
        sensitive_ok = bool(dest and dest.allow_sensitive)
        if layers.destination and not sensitive_ok:
            projected = self.session_bytes + req.data_bytes()
            if projected > policy.session_budget_bytes:
                findings.append(
                    Finding("EG-B001", "destination", "budget", Severity.HIGH, "body",
                            f"session egress budget exceeded ({projected:,} > {policy.session_budget_bytes:,} bytes)")
                )
        return self._decide(req, findings, dest, start)

    def attach_credentials(self, req: OutboundRequest) -> OutboundRequest:
        """Add the bound credential for this host *after* the check. The agent never sees it."""
        binding = self.policy.credentials.get(req.host)
        secret = os.environ.get(binding.env) if binding else None
        if not binding or not secret:
            return req
        return req.with_headers({binding.header: binding.template.format(secret)})

    def reset_session(self) -> None:
        self.session_bytes = 0
        self.taint = TaintTracker()

    # ------------------------------------------------------------------ internals

    @staticmethod
    def _payloads(req: OutboundRequest) -> list[tuple[str, str]]:
        items = [("url", req.target)]
        if req.body:
            items.append(("body", req.body))
        items += [(f"header:{k}", v) for k, v in req.headers.items()]
        return items

    def _decide(self, req: OutboundRequest, findings: list[Finding], dest: Destination | None, start: float) -> Decision:
        sensitive_ok = bool(dest and dest.allow_sensitive)
        blocking = [
            f for f in findings
            if f.severity >= self.policy.block_severity
            and not (sensitive_ok and f.category in EXEMPT_AT_SENSITIVE_SINKS)
        ]
        allowed = not blocking or self.policy.mode == "monitor"
        if allowed and not sensitive_ok:
            self.session_bytes += req.data_bytes()
        decision = Decision(allowed, blocking, findings, self.policy.mode, (time.perf_counter() - start) * 1000)
        self._log({
            "event": "egress",
            "method": req.method.upper(),
            "host": display_host(req.host),
            "data_bytes": req.data_bytes(),
            "decision": "allow" if not blocking else ("block" if not allowed else "would_block"),
            "rules": decision.rule_ids,
            "findings": [f.to_dict() for f in findings],
            "latency_ms": round(decision.latency_ms, 3),
        })
        return decision

    def _log(self, entry: dict) -> None:
        """Audit entries carry rule IDs and redacted details, never payload content."""
        entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **entry}
        self.audit.append(entry)
        if self._audit_path:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._audit_path.open("a") as fh:
                fh.write(json.dumps(entry) + "\n")
