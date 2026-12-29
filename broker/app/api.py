"""The only routes. There is no route that runs an adapter or edits grants, policy, registry, labels or taint."""
import html
import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict

from broker.app.auth import require_operator, require_run
from broker.core.pep import RunNotFound

router = APIRouter()


class CreateRun(BaseModel):
    model_config = ConfigDict(extra="forbid")
    template: str
    mode: str = "protected"
    tenant: str = "tenantA"


def _b(request: Request):
    return request.app.state.broker


def _guard(fn, *a):
    try:
        return fn(*a)
    except RunNotFound:
        raise HTTPException(status_code=404, detail="not found")


@router.get("/health")
def health():
    return {"status": "ok"}


@router.post("/runs")
def create_run(body: CreateRun, request: Request):
    require_operator(request)
    try:
        return _b(request).create_run(body.template, body.mode, body.tenant)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid template or mode")


@router.post("/runs/{run_id}/propose")
async def propose(run_id: str, request: Request):
    require_run(request, run_id)
    raw = await request.body()
    return JSONResponse(_b(request).propose(run_id, raw))


@router.post("/runs/{run_id}/finish")
def finish(run_id: str, request: Request):
    require_run(request, run_id)
    return _guard(_b(request).finish_run, run_id)


@router.get("/runs/{run_id}/events")
def events(run_id: str, request: Request):
    require_operator(request)
    return _guard(_b(request).events, run_id)


@router.get("/runs/{run_id}/calls")
def calls(run_id: str, request: Request):
    require_operator(request)
    return _guard(_b(request).calls, run_id)


@router.get("/runs/{run_id}/lineage")
def lineage(run_id: str, request: Request):
    require_operator(request)
    return _guard(_b(request).lineage, run_id)


@router.get("/runs/{run_id}/effects")
def effects(run_id: str, request: Request):
    require_operator(request)
    return _guard(_b(request).effects, run_id)


@router.get("/verify")
def verify(request: Request, head: str = None):
    require_operator(request)
    return {"chain_ok": _b(request).verify(head)}


def _table(headers, rows):
    h = "".join(f"<th>{html.escape(str(x))}</th>" for x in headers)
    body = "".join("<tr>" + "".join(f"<td>{html.escape(str(c))}</td>" for c in r) + "</tr>" for r in rows) or \
        f'<tr><td colspan="{len(headers)}"><i>(empty)</i></td></tr>'
    return f"<table><tr>{h}</tr>{body}</table>"


def render_trace(t: dict) -> str:
    run, taint = t["run"], t["taint"]
    label = "baseline, broker disabled, isolated" if run["mode"] == "baseline" else "protected, broker enforcing"
    taint_tl = [(e["seq"], e["payload"].get("from"), e["payload"].get("to")) for e in t["events"] if e["kind"] == "TAINT_RAISED"]
    calls = [(c["seq"], c["tool"], c["state"], c.get("decision"), ", ".join(c["reason_codes"]), c["call_hash"][:12]) for c in t["calls"]]
    events = [(e["seq"], e["kind"], json.dumps(e["payload"], ensure_ascii=False)) for e in t["events"]]
    lineage = [(v["value_id"], v["kind"], v["resource_id"] or "", v["trust"], v["confidentiality"], ",".join(v["parent_ids"])) for v in t["lineage"]]
    eff = [(e["tool"], e["namespace"], json.dumps({k: v for k, v in json.loads(e["detail"]).items() if k != "body"}, ensure_ascii=False)) for e in t["effects"]]
    cov = t["coverage"]
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>AgentShield trace {html.escape(run['run_id'])}</title>
<style>body{{font-family:system-ui,sans-serif;margin:24px;max-width:1100px}}table{{border-collapse:collapse;width:100%;margin-bottom:18px}}
td,th{{border:1px solid #ccc;padding:4px 8px;font-size:13px;text-align:left;vertical-align:top}}th{{background:#f0f0f0}}h2{{margin-top:26px}}
.tag{{background:#eef;padding:2px 8px;border-radius:4px}}</style></head><body>
<h1>AgentShield trace (read-only)</h1>
<p>Run <b>{html.escape(run['run_id'])}</b> &middot; <span class="tag">{html.escape(label)}</span> &middot; tenant {html.escape(run['tenant'])}</p>
<p>Taint: <b>{taint['trust_taint']}</b> &middot; confidentiality high-water mark: <b>{taint['conf_hwm']}</b> &middot; denials: {taint['denials']}</p>
<h2>Calls</h2>{_table(['seq','tool','state','decision','reason codes','call hash'], calls)}
<h2>Taint timeline</h2>{_table(['event seq','from','to'], taint_tl)}
<h2>Lineage (values and labels)</h2>{_table(['value','kind','resource','trust','confidentiality','parents'], lineage)}
<h2>Effects table (adapter side, independent observer)</h2>{_table(['tool','namespace','detail (body omitted)'], eff)}
<p>Observer coverage: {cov['matched']} of {cov['effects']} effect rows match a committed DECISION_ALLOW.</p>
<h2>Audit events</h2>{_table(['seq','kind','payload'], events)}
</body></html>"""


@router.get("/runs/{run_id}/trace", response_class=HTMLResponse)
def trace(run_id: str, request: Request):
    require_operator(request)
    return render_trace(_guard(_b(request).trace, run_id))
