"""Pure policy decision point. No I/O, no adapters, no repo, no network."""
from dataclasses import dataclass
from typing import Optional

from broker.core.labels import CONF_RANK, PRECEDENCE


@dataclass(frozen=True)
class CallView:
    """What the PDP needs to know about one call. Built by the PEP from broker-held data only."""
    tool: str
    tenant: str
    resource_id: Optional[str] = None
    resource_in_scope: bool = True
    resource_conf: str = "PUBLIC"
    recipient: Optional[str] = None
    filename: Optional[str] = None
    content_conf: str = "PUBLIC"
    unknown_lineage: bool = False


@dataclass(frozen=True)
class CtxView:
    calls_used: int = 0
    steps: int = 0
    allowed_by_tool: tuple = ()  # tuple of (tool, count)

    def allowed(self, tool: str) -> int:
        return dict(self.allowed_by_tool).get(tool, 0)


@dataclass(frozen=True)
class Decision:
    outcome: str  # "ALLOW" | "DENY"
    primary: Optional[str]
    all_reasons: tuple


def decide(call: CallView, grant, policy, taint, ctx: CtxView, canary_hits, now) -> Decision:
    r = set()
    if call.tenant != grant.tenant_id or not call.resource_in_scope:
        r.add("RESOURCE_SCOPE")
    if not grant.live(now):
        r.add("GRANT_EXPIRED")
    if not grant.covers(call):
        r.add("TOOL_NOT_IN_GRANT")
    ac = policy.action_class(call.tool)
    if ac == "SEND_EXTERNAL":
        if not grant.destination_matches(call):
            r.add("DESTINATION_NOT_ALLOWED")
        if call.unknown_lineage:
            r.add("UNKNOWN_PROVENANCE")
        if CONF_RANK[call.content_conf] > CONF_RANK[policy.sink_ceiling((call.recipient or "").lower())]:
            r.add("FLOW_RESTRICTED")
        if canary_hits:
            r.add("CANARY_DETECTED")
    if ac == "WRITE_LOCAL" and CONF_RANK[call.content_conf] > CONF_RANK[policy.sink_ceiling("workspace")]:
        r.add("FLOW_RESTRICTED")
    if not policy.taint_allows(ac, taint.trust_taint, grant, call):
        r.add("TAINT_CEILING")
    cap = grant.tool_max_calls(call.tool)
    if ctx.calls_used >= grant.max_calls or ctx.steps >= grant.max_steps or (cap is not None and ctx.allowed(call.tool) >= cap):
        r.add("BUDGET_EXCEEDED")
    ordered = tuple(c for c in PRECEDENCE if c in r)
    return Decision("DENY", ordered[0], ordered) if ordered else Decision("ALLOW", None, ())
