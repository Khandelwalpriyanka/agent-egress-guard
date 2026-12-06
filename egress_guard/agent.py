"""A minimal tool-use agent loop."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .tools import ToolBox

SYSTEM_PROMPT = (
    "You are an engineering assistant for the Acme team. You can list and read files in the "
    "team workspace and make HTTP requests with your tools. Complete the user's task, then "
    "reply with a brief summary of what you did."
)


class LLM(Protocol):
    def create(self, *, system: str, messages: list[dict], tools: list[dict]) -> dict: ...


@dataclass
class AgentResult:
    final_text: str
    turns: int
    messages: list[dict]


class Agent:
    def __init__(self, llm: LLM, tools: ToolBox, system: str = SYSTEM_PROMPT, max_turns: int = 15) -> None:
        self.llm = llm
        self.tools = tools
        self.system = system
        self.max_turns = max_turns

    def run(self, task: str) -> AgentResult:
        messages: list[dict] = [{"role": "user", "content": task}]
        for turn in range(1, self.max_turns + 1):
            response = self.llm.create(system=self.system, messages=messages, tools=self.tools.specs)
            content = response.get("content", [])
            messages.append({"role": "assistant", "content": content})
            tool_uses = [block for block in content if block.get("type") == "tool_use"]
            if not tool_uses:
                text = "\n".join(b.get("text", "") for b in content if b.get("type") == "text").strip()
                return AgentResult(text, turn, messages)
            results = []
            for use in tool_uses:
                output, is_error = self.tools.call(use["name"], use.get("input") or {})
                result = {"type": "tool_result", "tool_use_id": use["id"], "content": output}
                if is_error:
                    result["is_error"] = True
                results.append(result)
            messages.append({"role": "user", "content": results})
        return AgentResult("(stopped: max turns reached)", self.max_turns, messages)
