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
