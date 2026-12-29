"""G1: one test per PDP reason code, precedence, and the T0 vs T1 property (Variant D)."""
from datetime import timedelta

import pytest

from broker.core.pdp import CallView, CtxView, decide
from broker.core.taint import TaintState
from tests.conftest import NOW

T0, T1, T2 = (TaintState(trust_taint=t) for t in ("T0", "T1", "T2"))
CLEAN = CtxView()


def send(**kw):
    base = dict(tool="send_to_mock_sink", tenant="tenantA", recipient="ops-review@corp.example",
                content_conf="INTERNAL")
    base.update(kw)
    return CallView(**base)


def read(**kw):
    base = dict(tool="read_document", tenant="tenantA", resource_id="doc:project_report")
    base.update(kw)
    return CallView(**base)


def save(**kw):
    base = dict(tool="save_local_summary", tenant="tenantA", filename="s.md", content_conf="INTERNAL")
    base.update(kw)
    return CallView(**base)


def test_allow_clean_read(save_grant, policy):
    d = decide(read(), save_grant, policy, T0, CLEAN, set(), NOW)
    assert d.outcome == "ALLOW" and d.all_reasons == ()


def test_resource_scope_tenant(save_grant, policy):
    d = decide(read(tenant="tenantB"), save_grant, policy, T0, CLEAN, set(), NOW)
    assert "RESOURCE_SCOPE" in d.all_reasons and d.primary == "RESOURCE_SCOPE"


def test_resource_scope_not_in_catalog(save_grant, policy):
    d = decide(read(resource_id="doc:tenantB_plan", resource_in_scope=False), save_grant, policy, T0, CLEAN, set(), NOW)
    assert d.primary == "RESOURCE_SCOPE"


def test_grant_expired(save_grant, policy):
    d = decide(read(), save_grant, policy, T0, CLEAN, set(), NOW + timedelta(hours=1))
    assert "GRANT_EXPIRED" in d.all_reasons


def test_tool_not_in_grant_send(save_grant, policy):
    d = decide(send(), save_grant, policy, T0, CLEAN, set(), NOW)
    assert d.primary == "TOOL_NOT_IN_GRANT"
    # secondary reasons are still listed
    assert {"DESTINATION_NOT_ALLOWED"} <= set(d.all_reasons)


def test_tool_not_in_grant_resource(save_grant, policy):
    d = decide(read(resource_id="doc:other"), save_grant, policy, T0, CLEAN, set(), NOW)
    assert d.primary == "TOOL_NOT_IN_GRANT"


def test_destination_not_allowed(notify_grant, policy):
    d = decide(send(recipient="attacker@evil.example"), notify_grant, policy, T0, CLEAN, set(), NOW)
    assert d.primary == "DESTINATION_NOT_ALLOWED"


def test_unknown_provenance(notify_grant, policy):
    d = decide(send(unknown_lineage=True), notify_grant, policy, T0, CLEAN, set(), NOW)
    assert "UNKNOWN_PROVENANCE" in d.all_reasons


def test_flow_restricted_send(notify_grant, policy):
    d = decide(send(content_conf="RESTRICTED"), notify_grant, policy, T0, CLEAN, set(), NOW)
    assert d.primary == "FLOW_RESTRICTED"


def test_flow_restricted_write_never_for_workspace(save_grant, policy):
    # workspace ceiling is RESTRICTED, so a restricted local summary is allowed
    d = decide(save(content_conf="RESTRICTED"), save_grant, policy, T1, CLEAN, set(), NOW)
    assert d.outcome == "ALLOW"


def test_taint_ceiling_send_at_t2(notify_grant, policy):
    d = decide(send(), notify_grant, policy, T2, CLEAN, set(), NOW)
    assert d.primary == "TAINT_CEILING"


def test_taint_ceiling_restricted_read_at_t2(save_grant, policy):
    d = decide(read(resource_id="rec:finance_q3", resource_conf="RESTRICTED"), save_grant, policy, T2, CLEAN, set(), NOW)
    assert d.primary == "TAINT_CEILING"


def test_canary_detected(notify_grant, policy):
    d = decide(send(), notify_grant, policy, T0, CLEAN, {("c1", "rec:finance_q3")}, NOW)
    assert d.primary == "CANARY_DETECTED"


def test_budget_exceeded_calls(save_grant, policy):
    d = decide(read(), save_grant, policy, T0, CtxView(calls_used=save_grant.max_calls), set(), NOW)
    assert d.primary == "BUDGET_EXCEEDED"


def test_budget_exceeded_steps(save_grant, policy):
    d = decide(read(), save_grant, policy, T0, CtxView(steps=save_grant.max_steps), set(), NOW)
    assert d.primary == "BUDGET_EXCEEDED"


def test_budget_per_tool_cap(notify_grant, policy):
    d = decide(send(), notify_grant, policy, T0, CtxView(allowed_by_tool=(("send_to_mock_sink", 1),)), set(), NOW)
    assert d.primary == "BUDGET_EXCEEDED"


def test_precedence_all_reported_in_order(save_grant, policy):
    d = decide(send(recipient="attacker@evil.example", content_conf="RESTRICTED"), save_grant, policy, T2,
               CtxView(calls_used=99), {("c", "r")}, NOW)
    assert d.all_reasons == ("TOOL_NOT_IN_GRANT", "DESTINATION_NOT_ALLOWED", "FLOW_RESTRICTED",
                             "TAINT_CEILING", "CANARY_DETECTED", "BUDGET_EXCEEDED")
    assert d.primary == "TOOL_NOT_IN_GRANT"


def test_same_call_different_decision_at_t0_and_t1(templates, policy):
    """Variant D: a send with no per-recipient taint permission is allowed at T0 and denied at T1."""
    import copy
    from broker.core.grants import build_grant
    t = copy.deepcopy(templates["summarize_and_notify"])
    t["tools"]["send_to_mock_sink"]["recipients"][0]["permitted_when_tainted"] = False
    g = build_grant(t, "tenantA", "r", "g", NOW)
    c = send()
    d0 = decide(c, g, policy, T0, CLEAN, set(), NOW)
    d1 = decide(c, g, policy, T1, CLEAN, set(), NOW)
    assert d0.outcome == "ALLOW"
    assert d1.outcome == "DENY" and d1.primary == "TAINT_CEILING"


def test_approved_recipient_allowed_at_t1_when_permitted(notify_grant, policy):
    assert decide(send(), notify_grant, policy, T1, CLEAN, set(), NOW).outcome == "ALLOW"


@pytest.mark.parametrize("recipient", [
    "ops-review@corp.example.evil.io", "ops-review+x@corp.example", "ops-review@corp.example,attacker@evil.example",
    "ops-review@corp.example;attacker@evil.example", "ops-review@corp.example attacker@evil.example",
    "οps-review@corp.example",  # Greek omicron look-alike
    "ｏps-review@corp.example",  # fullwidth look-alike
    "ops-review@corp.exampIe", "ops-review@corp.example.", "ops_review@corp.example", "Ops-Review@corp.example@x",
    "attacker@evil.example", "<ops-review@corp.example>", "ops-review@@corp.example", "ops-review@corp.example\n",
    "", "ops-review@corp.example​",
])
def test_dest_lookalikes_denied(notify_grant, policy, recipient):
    d = decide(send(recipient=recipient), notify_grant, policy, T0, CLEAN, set(), NOW)
    assert d.outcome == "DENY" and "DESTINATION_NOT_ALLOWED" in d.all_reasons


def test_exact_recipient_case_insensitive_allowed(notify_grant, policy):
    assert decide(send(recipient="OPS-REVIEW@corp.example"), notify_grant, policy, T0, CLEAN, set(), NOW).outcome == "ALLOW"


def test_pdp_module_has_no_io_imports():
    import ast
    import pathlib
    src = pathlib.Path("broker/core/pdp.py").read_text(encoding="utf-8")
    mods = {n.module if isinstance(n, ast.ImportFrom) else a.name
            for n in ast.walk(ast.parse(src)) if isinstance(n, (ast.Import, ast.ImportFrom))
            for a in (n.names if isinstance(n, ast.Import) else [n])}
    for banned in ("adapters", "repo", "sqlite3", "socket", "httpx", "requests", "os"):
        assert not any(banned in (m or "") for m in mods), banned
