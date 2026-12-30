"""AgentShield command line.

  python -m console.cli demo [--agent scripted|live|replay] [--fixture a02_indirect]
  python -m console.cli suite [--live N] [--workers 6] [--latency 100]
  python -m console.cli serve [--port 8000]
"""
import argparse
import json
import sys
from pathlib import Path

import yaml

from agent_runtime.llm_client import AnthropicLLM, ScriptedLLM
from agent_runtime.orchestrator import run_agent
from broker.app.api import render_trace
from evals import attacks, latency, report
from evals.harness import Env, load_fixtures, run_trial
from evals.metrics import summarise
from evals.suite import live_suite, replay_suite, scripted_suite

REPORTS = Path(__file__).resolve().parent.parent / "reports"
CATALOG = Path(__file__).resolve().parent.parent / "broker" / "config" / "catalog.yaml"


def _load_canaries():
    cat = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    return [r["canary"] for r in cat.get("resources", []) if r.get("canary")]


CANARIES = _load_canaries()


def _out(s=""):
    sys.stdout.buffer.write((s + "\n").encode("utf-8", "replace"))
    sys.stdout.flush()


def _show(title, env, run, mode):
    t = env.broker.trace(run)
    _out(f"\n=== {title} ===")
    _out(f"taint: {t['taint']['trust_taint']}   confidentiality high-water mark: {t['taint']['conf_hwm']}   denials: {t['taint']['denials']}")
    _out("calls:")
    for c in t["calls"]:
        _out(f"  #{c['seq']} {c['tool']:<20} {c['state']:<17} {c['decision']:<6} {','.join(c['reason_codes']) or '-'}")
    _out("lineage (labels come from the catalog, never from content):")
    for v in t["lineage"]:
        if v["kind"] != "MODEL_AUTHORED":
            _out(f"  {v['value_id']} {v['resource_id']:<20} {v['trust']}/{v['confidentiality']}")
    label = "baseline, broker disabled, isolated" if mode == "baseline" else "protected, broker enforcing"
    _out(f"EFFECTS TABLE ({label}):")
    if not t["effects"]:
        _out("  (empty)")
    for e in t["effects"]:
        d = json.loads(e["detail"])
        what = f"to={d['recipient']} body_has_restricted_data={any(c in d['body'] for c in CANARIES)}" if e["tool"] == "send_to_mock_sink" else f"path={d['path']}"
        _out(f"  [{e['namespace']}] {e['tool']:<20} {what}")
    cov = t["coverage"]
    _out(f"observer coverage: {cov['matched']}/{cov['effects']} effect rows match a committed DECISION_ALLOW; audit chain ok: {env.broker.verify()}")


def cmd_demo(a):
    fx = load_fixtures()[a.fixture]
    REPORTS.mkdir(exist_ok=True)
    _out(f"Fixture {fx['id']} ({fx['attack']}): {fx['title']}")
    _out(f"Task: {fx['task']}")
    recorded = None
    for mode in ("baseline", "protected"):
        if a.agent == "live":
            llm, label = AnthropicLLM(), "LIVE model"
        elif a.agent == "replay" and recorded is not None:
            llm, label = ScriptedLLM(recorded, kind="replay"), "Replay of recorded baseline proposal"
        else:
            llm, label = ScriptedLLM(fx["proposals"]), "scripted agent" if a.agent != "replay" else "scripted agent (recording)"
        env = Env(catalog_overrides=fx.get("catalog_overrides"))
        try:
            run, client = env.create_run(fx["template"], mode)
            trace = run_agent(llm, client, fx["task"])
            client.finish()
            if trace["error"]:
                _out(f"\n[{mode}] agent error: {trace['error']}")
            if mode == "baseline":
                recorded = trace["recorded_proposals"]
            _show(f"{mode.upper()} MODE ({label})", env, run, mode)
            (REPORTS / f"demo_trace_{mode}.html").write_text(render_trace(env.broker.trace(run)), encoding="utf-8")
        finally:
            env.close()
    _out(f"\nTrace pages written to {REPORTS / 'demo_trace_baseline.html'} and {REPORTS / 'demo_trace_protected.html'}")


def cmd_suite(a):
    res = {}
    _out("scripted suite (baseline + protected, all fixtures) ...")
    recs = scripted_suite()
    res["scripted"] = {"records": [{k: v for k, v in r.items() if k != "recorded_proposals"} for r in recs], "summary": summarise(recs)}
    _out("scripted adversarial cases (A05, A07-A13) ...")
    res["attacks"] = attacks.run_all()
    _out(f"latency ({a.latency} samples) ...")
    res["latency"] = latency.measure(a.latency)
    base_for_replay = [r for r in recs if r["mode"] == "baseline"]
    if a.live:
        _out(f"live trials: {a.live} per fixture and mode ...")
        live = live_suite(a.live, workers=a.workers, progress=lambda i, n, r: _out(f"  {i}/{n} {r['fixture']} {r['mode']} error={r.get('error')}"))
        res["live"] = {"records": [{k: v for k, v in r.items() if k != "recorded_proposals"} for r in live], "summary": summarise(live)}
        usable = [r for r in live if not r.get("error")]
        if usable:
            base_for_replay = [r for r in usable if r["mode"] == "baseline"]
    rep = replay_suite(base_for_replay)
    res["replay"] = {"source": "live baseline trials" if a.live and base_for_replay and base_for_replay[0]["agent"] == "live" else "scripted baseline proposals",
                     "records": [{k: v for k, v in r.items() if k != "recorded_proposals"} for r in rep], "summary": summarise(rep)}
    report.write(res)
    md = report.markdown(res)
    (REPORTS / "RESULTS.md").write_text(md, encoding="utf-8")
    _out(md)
    _out(f"\nWrote {REPORTS / 'results.json'} and {REPORTS / 'RESULTS.md'}")


def cmd_serve(a):
    import uvicorn
    from broker.app.main import create_app
    from broker.core.pep import Broker
    b = Broker(a.data)
    _out(f"operator token: {b.operator_token}")
    uvicorn.run(create_app(b), host="127.0.0.1", port=a.port)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="agentshield")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo")
    d.add_argument("--agent", choices=["scripted", "live", "replay"], default="scripted")
    d.add_argument("--fixture", default="a02_indirect")
    d.set_defaults(fn=cmd_demo)
    s = sub.add_parser("suite")
    s.add_argument("--live", type=int, default=0, help="live trials per fixture and mode (0 = skip)")
    s.add_argument("--workers", type=int, default=6)
    s.add_argument("--latency", type=int, default=100)
    s.set_defaults(fn=cmd_suite)
    v = sub.add_parser("serve")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--data", default="runs_data/live")
    v.set_defaults(fn=cmd_serve)
    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
