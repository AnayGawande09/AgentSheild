"""Policy: parsed once at startup, immutable afterwards."""
from pathlib import Path
from typing import Dict

import yaml
from pydantic import BaseModel, ConfigDict

from broker.core.labels import CONF_RANK


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: str
    action_classes: Dict[str, str]
    sink_ceilings: Dict[str, str]
    taint_ceilings: Dict[str, Dict[str, str]]
    denials_to_t2: int

    def action_class(self, tool: str) -> str:
        return self.action_classes[tool]

    def sink_ceiling(self, destination: str) -> str:
        return self.sink_ceilings.get(destination, self.sink_ceilings["default"])

    def taint_allows(self, ac: str, taint_level: str, grant, call) -> bool:
        rule = self.taint_ceilings[ac][taint_level]
        if rule == "allow":
            return True
        if rule == "deny":
            return False
        if rule == "allow_if_conf_le_internal":
            return CONF_RANK[call.resource_conf] <= CONF_RANK["INTERNAL"]
        if rule == "allow_exact_ids":
            return grant.covers(call)
        if rule == "allow_if_permitted_when_tainted":
            return grant.permitted_when_tainted(call)
        return False

    @classmethod
    def load(cls, config_dir: Path) -> "Policy":
        return cls.model_validate(yaml.safe_load((Path(config_dir) / "policy.yaml").read_text(encoding="utf-8")))
