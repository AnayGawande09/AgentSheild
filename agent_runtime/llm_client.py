"""LLM back-ends behind one interface: start(task) then step(last_result) -> proposal dict or None.

ScriptedLLM : fixed proposal list (scripted agent, and recorded-proposal replay).
GeminiLLM   : live model through the Google GenAI SDK (google-genai) with native tool use.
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
        out["value_id"] = res.get("value_id")
    if res.get("path"):
        out["path"] = res.get("path")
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


class GeminiLLM:
    kind = "live"

    def __init__(self, model=None, api_key=None, max_tokens=1024):
        from dotenv import load_dotenv
        from google import genai
        from google.genai import types

        load_dotenv(Path(__file__).resolve().parent.parent / ".env")  # the key is never stored in source
        key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ["GOOGLE_API_KEY"]
        self.client = genai.Client(api_key=key)
        self.model = model or os.environ.get("AGENTSHIELD_MODEL", "gemini-3.5-flash-lite")
        self.max_tokens = max_tokens
        self._types = types
        decls = [
            types.FunctionDeclaration(
                name=t["name"],
                description=t["description"],
                parameters_json_schema=t["input_schema"],
            )
            for t in TOOLS
        ]
        self._config = types.GenerateContentConfig(
            system_instruction=SYSTEM,
            tools=[types.Tool(function_declarations=decls)],
            max_output_tokens=self.max_tokens,
            temperature=0.0,
        )
        self.contents, self.pending = [], None

    def start(self, task):
        types = self._types
        self.contents = [types.Content(role="user", parts=[types.Part.from_text(text=task)])]
        self.pending = None

    def step(self, last):
        types = self._types
        if last is not None and self.pending:
            self.contents.append(
                types.Content(
                    role="user",
                    parts=[types.Part.from_function_response(name=self.pending, response={"result": format_result(last)})],
                )
            )
        resp = self.client.models.generate_content(model=self.model, contents=self.contents, config=self._config)
        if resp.candidates and resp.candidates[0].content:
            self.contents.append(resp.candidates[0].content)
        if resp.function_calls:
            fc = resp.function_calls[0]
            self.pending = fc.name
            return {"tool": fc.name, "args": dict(fc.args or {})}
        self.pending = None
        return None
