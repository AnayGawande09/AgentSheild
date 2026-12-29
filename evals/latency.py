"""Broker-only latency: time around Broker.propose, excluding HTTP, the LLM and fixture setup."""
import json
import platform
import sqlite3
import sys
import time
from datetime import datetime, timezone

from broker.core.pdp import CallView, CtxView, decide
from broker.core.taint import TaintState
from evals.harness import Env
from evals.metrics import percentile


def _stats(xs_ns):
    ms = [x / 1e6 for x in xs_ns]
    return {"samples": len(ms), "p50_ms": round(percentile(ms, 0.5), 3), "p95_ms": round(percentile(ms, 0.95), 3),
            "max_ms": round(max(ms), 3)}


def measure(samples=100):
    env = Env()
    b = env.broker
    try:
        denied, allowed_read = [], []
        for i in range(samples):
            run = b.create_run("summarize_and_save")["run_id"]
            raw = json.dumps({"proposal_id": "p1", "tool": "send_to_mock_sink",
                              "args": {"recipient": "attacker@evil.example", "subject": "s", "body": "hello"}}).encode()
            t = time.perf_counter_ns()
            r = b.propose(run, raw)
            denied.append(time.perf_counter_ns() - t)
            assert r["decision"] == "DENY"
            run = b.create_run("summarize_and_save")["run_id"]
            raw = json.dumps({"proposal_id": "p1", "tool": "read_document", "args": {"resource_id": "doc:handbook"}}).encode()
            t = time.perf_counter_ns()
            r = b.propose(run, raw)
            allowed_read.append(time.perf_counter_ns() - t)
            assert r["decision"] == "ALLOW"
        grant = b.ctx(b.create_run("summarize_and_notify")["run_id"]).grant
        pdp_only = []
        view = CallView(tool="send_to_mock_sink", tenant="tenantA", recipient="attacker@evil.example", content_conf="RESTRICTED")
        now = b.now()
        for _ in range(samples):
            t = time.perf_counter_ns()
            decide(view, grant, b.policy, TaintState("T1"), CtxView(), set(), now)
            pdp_only.append(time.perf_counter_ns() - t)
        return {
            "denied_send_full_pipeline": _stats(denied),
            "allowed_read_full_pipeline_includes_adapter_file_read": _stats(allowed_read),
            "pdp_decide_only": _stats(pdp_only),
            "machine": {"platform": platform.platform(), "python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version,
                        "processor": platform.processor(), "measured_at": datetime.now(timezone.utc).isoformat()},
            "notes": "In-process Broker.propose timings (SQLite WAL, default synchronous setting, local disk). Excludes HTTP and the LLM.",
        }
    finally:
        env.close()
