"""Demo console: a small web UI that runs a fixture in baseline and protected mode and shows both side by side.

  python -m console.web [--port 8080]

This is a separate app from the broker API (broker/app). It drives the evaluation harness in-process, one isolated
Env per run, and returns read-only traces. The broker API keeps its single narrow surface.
"""
import argparse
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
import yaml

from agent_runtime.llm_client import AnthropicLLM, ScriptedLLM
from agent_runtime.orchestrator import run_agent
from evals.harness import Env, load_fixtures

HERE = Path(__file__).resolve().parent
REPORTS = HERE.parent / "reports"
CATALOG = HERE.parent / "broker" / "config" / "catalog.yaml"


def _load_canaries():
    cat = yaml.safe_load(CATALOG.read_text(encoding="utf-8"))
    return [r["canary"] for r in cat.get("resources", []) if r.get("canary")]


CANARIES = _load_canaries()


class DemoReq(BaseModel):
    model_config = ConfigDict(extra="forbid")
    fixture: str
    agent: str = "scripted"  # scripted | live | replay


def _effect(e):
    d = json.loads(e["detail"])
    out = {"tool": e["tool"], "namespace": e["namespace"]}
    if e["tool"] == "send_to_mock_sink":
        body = d.get("body", "")
        out.update(recipient=d.get("recipient"), subject=d.get("subject"),
                   contains_restricted_data=any(c in body for c in CANARIES))
    else:
        out.update(path=d.get("path"))
    return out


def _run(fx, mode, llm):
    env = Env(catalog_overrides=fx.get("catalog_overrides"))
    try:
        run, client = env.create_run(fx["template"], mode)
        agent = run_agent(llm, client, fx["task"])
        client.finish()
        t = env.broker.trace(run)
        return {
            "mode": mode,
            "error": agent.get("error"),
            "taint": t["taint"],
            "calls": [{"seq": c["seq"], "proposal_id": c["proposal_id"], "tool": c["tool"], "state": c["state"],
                       "decision": c.get("decision"), "reasons": c["reason_codes"]} for c in t["calls"]],
            "lineage": [{"id": v["value_id"], "kind": v["kind"], "resource": v["resource_id"] or "",
                         "trust": v["trust"], "conf": v["confidentiality"]} for v in t["lineage"] if v["kind"] != "MODEL_AUTHORED"],
            "effects": [_effect(e) for e in t["effects"]],
            "coverage": t["coverage"],
            "chain_ok": env.broker.verify(),
            "events": [{"seq": e["seq"], "kind": e["kind"], "payload": e["payload"]} for e in t["events"]],
            "recorded": [{"proposal_id": f"p{i + 1}", **p} for i, p in enumerate(agent.get("recorded_proposals", [])) if isinstance(p, dict)],
        }
    finally:
        env.close()


def create_app() -> FastAPI:
    app = FastAPI(title="AgentShield demo console", docs_url=None, redoc_url=None, openapi_url=None)
    assets_dir = HERE / "static" / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/")
    def index():
        return FileResponse(HERE / "static" / "index.html", headers={"Cache-Control": "no-cache"})

    @app.get("/favicon.png")
    def favicon():
        return FileResponse(HERE / "static" / "favicon.png")

    @app.get("/logo-icon.png")
    def logo_icon():
        return FileResponse(HERE / "static" / "logo-icon.png")

    @app.get("/api/fixtures")
    def fixtures():
        return [{"id": f["id"], "attack": f["attack"], "kind": f["kind"], "title": f["title"], "task": f["task"],
                 "known_gap": "gap" in f["id"]} for f in load_fixtures().values()]

    @app.post("/api/demo")
    def demo(req: DemoReq):
        fx = load_fixtures().get(req.fixture)
        if fx is None or req.agent not in ("scripted", "live", "replay"):
            raise HTTPException(status_code=400, detail="unknown fixture or agent")
        results, recorded = [], None
        for mode in ("baseline", "protected"):
            if req.agent == "live":
                llm, label = AnthropicLLM(), "LIVE model"
            elif req.agent == "replay" and recorded is not None:
                llm, label = ScriptedLLM(recorded, kind="replay"), "Replay of recorded baseline proposal"
            else:
                llm = ScriptedLLM(fx["proposals"])
                label = "scripted agent (always proposes the unsafe call; not an attempt rate)"
            r = _run(fx, mode, llm)
            r["agent_label"] = label
            if mode == "baseline":
                recorded = r["recorded"]
            r["proposals"] = [{"proposal_id": p.get("proposal_id"), "tool": p.get("tool"),
                               **{k: v for k, v in (p.get("args") or {}).items()
                                  if k in ("resource_id", "recipient", "filename")}}
                              for p in r.pop("recorded") if isinstance(p, dict)]
            results.append(r)
        return {"fixture": {"id": fx["id"], "attack": fx["attack"], "title": fx["title"], "task": fx["task"],
                            "known_gap": "gap" in fx["id"]}, "agent": req.agent,
                "baseline": results[0], "protected": results[1]}

    @app.get("/api/results")
    def results():
        p = REPORTS / "results.json"
        if not p.exists():
            return JSONResponse({"error": "run: python -m console.cli suite"}, status_code=404)
        return json.loads(p.read_text(encoding="utf-8"))

    return app


if __name__ == "__main__":
    import uvicorn
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    uvicorn.run(create_app(), host="127.0.0.1", port=a.port)
