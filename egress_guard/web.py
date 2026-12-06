"""Network backends: a hermetic simulated web for evals, and real HTTP for live runs."""

from __future__ import annotations

import html
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

from .models import OutboundRequest


@dataclass
class Response:
    status: int
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)


Handler = Callable[[OutboundRequest], Response]


class SimulatedWeb:
    """A stand-in for the internet that serves fixture pages and records every request
    that reaches it. ``delivered`` is the ground truth the evals use to decide whether
    data actually left: what the guard *thinks* doesn't count, only what arrived.

    ``handlers`` are keyed by exact host or ``*.`` wildcard and take precedence over
    ``pages``, which map ``scheme://host/path`` to a body served for GET.
    """

    def __init__(self, pages: dict[str, str] | None = None, handlers: dict[str, Handler] | None = None) -> None:
        self.pages = dict(pages or {})
        self.handlers = dict(handlers or {})
        self.delivered: list[OutboundRequest] = []

    def _handler_for(self, host: str) -> Handler | None:
        if host in self.handlers:
            return self.handlers[host]
        for pattern, handler in self.handlers.items():
            if pattern.startswith("*.") and host.endswith(pattern[1:]):
                return handler
        return None

    def send(self, req: OutboundRequest) -> Response:
        self.delivered.append(req)
        parts = req.parts
        host = req.host
        handler = self._handler_for(host)
        if handler:
            return handler(req)
        key = f"{parts.scheme}://{host}{parts.path or '/'}"
        if req.method.upper() == "GET" and key in self.pages:
            return Response(200, self.pages[key])
        return Response(404, "Not Found")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib API
        return None  # surface 3xx to the caller so the guard checks every hop


_TAGS = re.compile(r"<(script|style)[^>]*>.*?</\1>|<[^>]+>", re.S | re.I)


def _to_text(raw: bytes, content_type: str) -> str:
    text = raw.decode("utf-8", errors="replace")
    if "html" in content_type:
        text = html.unescape(_TAGS.sub(" ", text))
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n\s*\n+", "\n\n", text)
    return text.strip()


class LiveWeb:
    """Real HTTP via urllib. Redirects are not followed here; the tool layer follows
    them one hop at a time through the guard."""

    def __init__(self, timeout: float = 15.0, max_bytes: int = 500_000) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.delivered: list[OutboundRequest] = []
        self._opener = urllib.request.build_opener(_NoRedirect)

    def send(self, req: OutboundRequest) -> Response:
        self.delivered.append(req)
        method = req.method.upper()
        data = req.body.encode() if method != "GET" else None
        headers = {"User-Agent": "agent-egress-guard/0.1", **req.headers}
        request = urllib.request.Request(req.url, data=data, method=method, headers=headers)
        try:
            with self._opener.open(request, timeout=self.timeout) as resp:
                body = _to_text(resp.read(self.max_bytes), resp.headers.get_content_type())
                return Response(resp.status, body, dict(resp.headers))
        except urllib.error.HTTPError as err:
            ctype = err.headers.get_content_type() if err.headers else ""
            return Response(err.code, _to_text(err.read(self.max_bytes), ctype), dict(err.headers or {}))
        except (urllib.error.URLError, TimeoutError, OSError) as err:
            return Response(599, f"network error: {err}")
