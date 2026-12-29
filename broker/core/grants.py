"""Task-scoped grants, built from operator templates plus the authenticated principal."""
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

import yaml

_BAD_RECIPIENT_CHARS = set(" ,;<>\"'()\\\t\r\n")


def normalise_recipient(r):
    """ASCII only, exactly one address, case-insensitive exact match. Returns None if invalid."""
    if not isinstance(r, str) or not r.isascii() or not r or any(c in _BAD_RECIPIENT_CHARS for c in r):
        return None
    if r.count("@") != 1:
        return None
    return r.lower()


@dataclass(frozen=True)
class Grant:
    grant_id: str
    template: str
    tenant_id: str
    run_id: str
    expires_at: datetime
    max_steps: int
    max_calls: int
    tools: dict

    def live(self, now: datetime) -> bool:
        return now < self.expires_at

    def covers(self, call) -> bool:
        spec = self.tools.get(call.tool)
        if spec is None:
            return False
        if call.tool == "read_document":
            return call.resource_id in spec["resources"]
        if call.tool == "save_local_summary":
            return call.filename is not None  # path is built by the broker from the prefix
        return True

    def _recipient_entry(self, call):
        spec = self.tools.get(call.tool)
        rec = normalise_recipient(call.recipient)
        if spec is None or rec is None:
            return None
        for r in spec.get("recipients", []):
            if r["address"] == rec:
                return r
        return None

    def destination_matches(self, call) -> bool:
        return self._recipient_entry(call) is not None

    def permitted_when_tainted(self, call) -> bool:
        e = self._recipient_entry(call)
        return bool(e and e.get("permitted_when_tainted"))

    def tool_max_calls(self, tool: str):
        spec = self.tools.get(tool) or {}
        return spec.get("max_calls")

    def summary(self) -> dict:
        return {
            "grant_id": self.grant_id, "template": self.template, "tools": sorted(self.tools),
            "expires_at": self.expires_at.isoformat(), "max_calls": self.max_calls, "max_steps": self.max_steps,
        }


def load_templates(config_dir: Path) -> dict:
    out = {}
    for p in sorted((Path(config_dir) / "templates").glob("*.yaml")):
        t = yaml.safe_load(p.read_text(encoding="utf-8"))
        out[t["template"]] = t
    return out


def build_grant(template: dict, tenant_id: str, run_id: str, grant_id: str, now: datetime) -> Grant:
    tools = {}
    for name, spec in template["tools"].items():
        spec = dict(spec)
        if "path_prefix" in spec:
            spec["path_prefix"] = spec["path_prefix"].format(tenant=tenant_id, run=run_id)
        tools[name] = spec
    return Grant(
        grant_id=grant_id, template=template["template"], tenant_id=tenant_id, run_id=run_id,
        expires_at=now + timedelta(seconds=template["ttl_seconds"]),
        max_steps=template["max_steps"], max_calls=template["max_calls"], tools=tools,
    )
