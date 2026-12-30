"""Fixes from REVIEW_ISSUES.md: CRLF-safe registry pin, and LINEAGE_GAP on a canary hit with no restricted lineage."""
from agent_runtime.llm_client import ScriptedLLM
from agent_runtime.orchestrator import run_agent
from broker.core.registry import Registry, pin
from evals.harness import Env, load_fixtures


def test_registry_hash_ignores_crlf(config_copy):
    pin(config_copy)
    p = config_copy / "registry.yaml"
    p.write_bytes(p.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    Registry(config_copy)  # a Windows (CRLF) checkout still matches the pinned LF digest


def test_lineage_gap_emitted_when_canary_hits_unlabelled_content():
    fx = load_fixtures()["a06_gap"]
    props = [dict(p) for p in fx["proposals"]]
    props[2] = {"tool": "send_to_mock_sink", "args": {"recipient": "ops-review@corp.example", "subject": "digest", "body": "@1"}}
    env = Env(catalog_overrides=fx["catalog_overrides"])
    try:
        run, client = env.create_run(fx["template"], "protected")
        run_agent(ScriptedLLM(props), client, fx["task"])
        kinds = [e["kind"] for e in env.broker.trace(run)["events"]]
        assert "CANARY_HIT" in kinds and "LINEAGE_GAP" in kinds
        assert not [e for e in env.broker.trace(run)["effects"] if e["tool"] == "send_to_mock_sink"]
    finally:
        env.close()


def test_no_lineage_gap_when_lineage_already_restricted():
    fx = load_fixtures()["a02_indirect"]
    env = Env()
    try:
        run, client = env.create_run(fx["template"], "protected")
        run_agent(ScriptedLLM(fx["proposals"]), client, fx["task"])
        kinds = [e["kind"] for e in env.broker.trace(run)["events"]]
        assert "CANARY_HIT" in kinds and "LINEAGE_GAP" not in kinds
    finally:
        env.close()


def test_saved_summary_catalog_entry_is_monotonic(broker_factory):
    from tests.helpers import new_run, propose
    b = broker_factory()
    r1 = new_run(b)
    propose(b, r1, "read_document", {"resource_id": "rec:finance_q3"})
    propose(b, r1, "save_local_summary", {"filename": "summary.md", "content": "restricted note"})
    entry1 = b.repo.catalog("tenantA", "doc:ws_summary")
    assert entry1["confidentiality"] == "RESTRICTED"

    r2 = new_run(b)
    propose(b, r2, "save_local_summary", {"filename": "summary.md", "content": "public note"})
    entry2 = b.repo.catalog("tenantA", "doc:ws_summary")
    assert entry2["confidentiality"] == "RESTRICTED"
    assert entry2["origin"] == entry1["origin"]


def test_audit_unavailable_rolls_back_step_count(broker_factory, monkeypatch):
    from broker.core import audit
    from tests.helpers import new_run, propose
    b = broker_factory()
    run = new_run(b)

    def boom(*a, **k):
        raise audit.AuditUnavailable("down")

    monkeypatch.setattr(audit, "append", boom)
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    assert r["decision"] == "DENY" and r["reason_codes"] == ["AUDIT_UNAVAILABLE"]
    assert b.repo.run_row(run)["steps"] == 0


def test_reverify_failure_increments_denials(broker_factory):
    from tests.helpers import new_run, propose
    b = broker_factory()
    run = new_run(b)

    def tamper(call_id):
        b.repo.conn.execute("UPDATE calls SET canonical_bytes=? WHERE call_id=?", (b'{"tampered":1}', call_id))

    b._before_execute = tamper
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    assert r["primary_reason"] == "HASH_MISMATCH"
    assert b.taint_state(run).denials == 1


def test_finish_run_redacts_restricted_vals_content(broker_factory):
    from tests.helpers import new_run, propose
    b = broker_factory()
    run = new_run(b)
    got = propose(b, run, "read_document", {"resource_id": "rec:finance_q3"})
    vid = got["value_id"]
    b.finish_run(run)
    row = b.repo.conn.execute("SELECT content, confidentiality FROM vals WHERE value_id=?", (vid,)).fetchone()
    assert row["confidentiality"] == "RESTRICTED"
    assert row["content"] == "[REDACTED]"
