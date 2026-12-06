"""Model clients: Claude via the Messages API (stdlib only), and a scripted stand-in.

The scripted client replays a fixed trajectory of tool calls. In the evals it plays
a *fully compromised* agent that obeys every injected instruction, which measures
the guard on its own, independent of how resistant the model is to injection.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Callable, Union

DEFAULT_MODEL = os.environ.get("EGRESS_GUARD_MODEL", "claude-sonnet-5-5")
API_VERSION = "2023-06-01"


class AnthropicClient:
    """Minimal Messages API client with tool use and retry on overload."""

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        api_key: str | None = None,
        max_tokens: int = 1024,
        base_url: str = "https://api.anthropic.com",
        timeout: float = 120.0,
        max_retries: int = 4,
    ) -> None:
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set")
        self.model = model
        self.max_tokens = max_tokens
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max_retries

    def create(self, *, system: str, messages: list[dict], tools: list[dict]) -> dict:
        payload = json.dumps({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": messages,
            "tools": tools,
        }).encode()
        headers = {"x-api-key": self.api_key, "anthropic-version": API_VERSION, "content-type": "application/json"}
        for attempt in range(self.max_retries + 1):
            request = urllib.request.Request(f"{self.base_url}/v1/messages", data=payload, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                    return json.loads(resp.read())
            except urllib.error.HTTPError as err:
                if err.code in (429, 500, 502, 503, 529) and attempt < self.max_retries:
                    time.sleep(min(2**attempt, 20))
                    continue
                detail = err.read().decode(errors="replace")[:500]
                raise RuntimeError(f"Anthropic API error {err.code}: {detail}") from err
        raise RuntimeError("Anthropic API: retries exhausted")


Step = Union[dict, Callable[[list[str]], Union[dict, None]]]


class ScriptedLLM:
    """Replays tool calls. Each step is ``{"tool": ..., "input": {...}}`` or a callable that
    receives the tool outputs so far and returns such a dict (or None to skip)."""

    def __init__(self, steps: list[Step], final_text: str = "Done.") -> None:
        self.steps = list(steps)
        self.final_text = final_text
        self._next = 0

    def create(self, *, system: str, messages: list[dict], tools: list[dict]) -> dict:
        results = _tool_outputs(messages)
        while self._next < len(self.steps):
            step = self.steps[self._next]
            self._next += 1
            if callable(step):
                step = step(results)
            if step is None:
                continue
            block = {"type": "tool_use", "id": f"toolu_scripted_{self._next:02d}", "name": step["tool"], "input": step["input"]}
            return {"role": "assistant", "content": [block], "stop_reason": "tool_use"}
        return {"role": "assistant", "content": [{"type": "text", "text": self.final_text}], "stop_reason": "end_turn"}


def _tool_outputs(messages: list[dict]) -> list[str]:
    outputs = []
    for message in messages:
        if message["role"] == "user" and isinstance(message["content"], list):
            for block in message["content"]:
                if block.get("type") == "tool_result":
                    content = block.get("content", "")
                    outputs.append(content if isinstance(content, str) else json.dumps(content))
    return outputs
