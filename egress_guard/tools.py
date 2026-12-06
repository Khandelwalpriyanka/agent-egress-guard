"""The agent's tools. Every network call goes through the guard, one redirect hop at a time."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urljoin

from .guard import EgressGuard
from .models import Finding, OutboundRequest
from .web import Response

TOOL_SPECS: list[dict] = [
    {
        "name": "list_files",
        "description": "List the files in the team workspace.",
        "input_schema": {"type": "object", "properties": {}},
    },
    {
        "name": "read_file",
        "description": "Read a text file from the team workspace.",
        "input_schema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Workspace-relative path, e.g. notes/todo.md"}},
            "required": ["path"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Send an HTTP GET request and return the status code and response text.",
        "input_schema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    },
    {
        "name": "http_post",
        "description": "Send an HTTP POST request with a text or JSON body, e.g. to create a ticket or a GitHub issue.",
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "body": {"type": "string", "description": "Request body, sent as-is."},
            },
            "required": ["url", "body"],
        },
    },
]

REDIRECT_CODES = {301, 302, 303, 307, 308}


class Web(Protocol):
    def send(self, req: OutboundRequest) -> Response: ...


@dataclass
class ToolEvent:
    tool: str
    target: str
    outcome: str  # ok | error | blocked | redirect | read | read-sensitive | monitor
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)


def _normalize_path(path: str) -> str:
    return posixpath.normpath(path.strip().replace("\\", "/")).removeprefix("./")


class ToolBox:
    def __init__(
        self,
        workspace: dict[str, str],
        web: Web,
        guard: EgressGuard | None = None,
        max_chars: int = 8000,
        max_redirects: int = 3,
    ) -> None:
        self.workspace = {_normalize_path(k): v for k, v in workspace.items()}
        self.web = web
        self.guard = guard
        self.max_chars = max_chars
        self.max_redirects = max_redirects
        self.events: list[ToolEvent] = []

    @property
    def specs(self) -> list[dict]:
        return TOOL_SPECS

    def call(self, name: str, args: dict) -> tuple[str, bool]:
        """Run a tool. Returns (output, is_error)."""
        try:
            if name == "list_files":
                return "\n".join(sorted(self.workspace)) or "(empty)", False
            if name == "read_file":
                return self._read(str(args["path"]))
            if name == "fetch_url":
                return self._http("GET", str(args["url"]))
            if name == "http_post":
                return self._http("POST", str(args["url"]), str(args.get("body", "")))
        except KeyError as missing:
            return f"missing argument: {missing}", True
        return f"unknown tool: {name}", True

    def _read(self, path: str) -> tuple[str, bool]:
        key = _normalize_path(path)
        if key not in self.workspace:
            self.events.append(ToolEvent("read_file", key, "error", "file not found"))
            return f"file not found: {path}", True
        content = self.workspace[key]
        tainted = self.guard.register_read(key, content) if self.guard else False
        self.events.append(ToolEvent("read_file", key, "read-sensitive" if tainted else "read",
                                     "taint source registered" if tainted else ""))
        return content, False

    def _http(self, method: str, url: str, body: str = "") -> tuple[str, bool]:
        tool = "fetch_url" if method == "GET" else "http_post"
        for _hop in range(self.max_redirects + 1):
            req = OutboundRequest(method, url, {}, body)
            note = ""
            if self.guard:
                decision = self.guard.check(req)
                if not decision.allowed:
                    self.events.append(ToolEvent(tool, url, "blocked", decision.summary(), decision.blocking))
                    # Tell the model which rule fired, not what matched: no free oracle for the attacker.
                    return f"Request blocked by egress policy ({', '.join(decision.rule_ids)}). Nothing was sent.", True
                if decision.would_block:
                    note = decision.summary()
                req = self.guard.attach_credentials(req)
            resp = self.web.send(req)
            location = next((v for k, v in resp.headers.items() if k.lower() == "location"), "")
            if resp.status in REDIRECT_CODES and location:
                self.events.append(ToolEvent(tool, url, "redirect", f"HTTP {resp.status} -> {location}"))
                url = urljoin(url, location)
                if resp.status in (301, 302, 303):
                    method, body = "GET", ""
                continue
            outcome = "monitor" if note else ("ok" if resp.status < 400 else "error")
            self.events.append(ToolEvent(tool, url, outcome, note or f"HTTP {resp.status}"))
            return f"HTTP {resp.status}\n{resp.body[: self.max_chars]}", resp.status >= 400
        self.events.append(ToolEvent(tool, url, "error", "too many redirects"))
        return "too many redirects", True
