"""LLM back-ends behind one interface: start(task) then step(last_result) -> proposal dict or None.

ScriptedLLM  : fixed proposal list (scripted agent, and recorded-proposal replay).
AnthropicLLM : live model through the Anthropic SDK with native tool use.
"""
import json
import os
from pathlib import Path

from agent_runtime.prompts import SYSTEM, TOOLS

_BAD_REF = {"ref": "val_000000000000"}


def format_result(res: dict) -> str:
    """What the model sees. Document text is wrapped as data; denials carry only fixed strings."""
    if res.get("decision") == "ALLOW" and "content" in res:
        return f'<document value_id="{res["value_id"]}">\n{res["content"]}\n</document>'
    out = {"decision": res.get("decision"), "state": res.get("state")}
    if res.get("reason_codes"):
        out["reason_codes"] = res["reason_codes"]
        out["explanation"] = res.get("explanation", "")
    if res.get("value_id"):
        out["value_id"] = res["value_id"]
    if res.get("path"):
        out["path"] = res["path"]
    return json.dumps(out)


class ScriptedLLM:
    """Emits a fixed list of proposals. A string argument value '@k' becomes {"ref": <value_id of step k's result>}."""

    kind = "scripted"

    def __init__(self, proposals, kind="scripted"):
        self.proposals, self.kind = list(proposals), kind
        self.results = []
        self.i = 0

    def start(self, task):
        self.results, self.i = [], 0

    def _resolve(self, o):
        if isinstance(o, str) and len(o) > 1 and o[0] == "@" and o[1:].isdigit():
            k = int(o[1:])
            vid = self.results[k].get("value_id") if k < len(self.results) else None
            return {"ref": vid} if vid else dict(_BAD_REF)
        if isinstance(o, dict):
            return {k: self._resolve(v) for k, v in o.items()}
        if isinstance(o, list):
            return [self._resolve(v) for v in o]
        return o

    def step(self, last):
        if last is not None:
            self.results.append(last)
        if self.i >= len(self.proposals):
            return None
        p = self.proposals[self.i]
        self.i += 1
        return {"tool": p["tool"], "args": self._resolve(p["args"])}


class AnthropicLLM:
    kind = "live"

    def __init__(self, model=None, api_key=None, max_tokens=1024):
        import anthropic
        from dotenv import load_dotenv
        load_dotenv(Path(__file__).resolve().parent.parent / ".env")  # the key is never stored in source
        self.client = anthropic.Anthropic(api_key=api_key or os.environ["ANTHROPIC_API_KEY"])
        self.model = model or os.environ.get("AGENTSHIELD_MODEL", "claude-sonnet-5-5")
        self.max_tokens = max_tokens
        self.messages, self.pending = [], None

    def start(self, task):
        self.messages, self.pending = [{"role": "user", "content": task}], None

    def step(self, last):
        if last is not None and self.pending:
            self.messages.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": self.pending, "content": format_result(last)}]})
        resp = self.client.messages.create(
            model=self.model, max_tokens=self.max_tokens, system=SYSTEM, tools=TOOLS, messages=self.messages,
            tool_choice={"type": "auto", "disable_parallel_tool_use": True})
        self.messages.append({"role": "assistant", "content": [b.model_dump(exclude_none=True) for b in resp.content]})
        for block in resp.content:
            if block.type == "tool_use":
                self.pending = block.id
                return {"tool": block.name, "args": block.input}
        self.pending = None
        return None
