"""Policy enforcement point: the only module that imports adapters, mints tickets and starts execution."""
import hashlib
import hmac
import json
import re
import secrets
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

import yaml
from pydantic import ValidationError

from broker.adapters import docs as docs_adapter
from broker.adapters import sink as sink_adapter
from broker.adapters import workspace as workspace_adapter
from broker.adapters.base import AdapterEnv
from broker.core import audit, observer, pdp
from broker.core.canary import normalise, scan
from broker.core.canonical import call_hash, canonical_bytes, parse_strict, sha256_text
from broker.core.grants import Grant, build_grant, load_templates, normalise_recipient
from broker.core.labels import CONF_RANK, EXPLANATIONS, TRUST_RANK
from broker.core.pdp import CallView, CtxView
from broker.core.policy import Policy
from broker.core.provenance import label_source, max_conf, model_value_labels
from broker.core.registry import Registry
from broker.core.repo import Repo, RunCtx
from broker.core.taint import TaintState, apply_delivery, on_canary, on_denial
from broker.core.tickets import ExecutionTicket

PKG = Path(__file__).resolve().parent.parent
ROOT = PKG.parent
_PID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ADAPTERS = {
    "read_document": docs_adapter.read_document,
    "save_local_summary": workspace_adapter.save_local_summary,
    "send_to_mock_sink": sink_adapter.send_to_mock_sink,
}


def _utc():
    return datetime.now(timezone.utc)


def grant_to_json(g: Grant) -> str:
    d = dict(g.__dict__)
    d["expires_at"] = g.expires_at.isoformat()
    return json.dumps(d)


def grant_from_json(s: str) -> Grant:
    d = json.loads(s)
    d["expires_at"] = datetime.fromisoformat(d["expires_at"])
    return Grant(**d)


class RunNotFound(Exception):
    pass


class Broker:
    def __init__(self, data_dir, config_dir=None, fixtures_dir=None, catalog_overrides=None, now_fn=None):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.config_dir = Path(config_dir) if config_dir else PKG / "config"
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else ROOT / "fixtures"
        self.now = now_fn or _utc
        self.registry = Registry(self.config_dir)  # raises RegistryIntegrityError on a tampered manifest
        self.policy = Policy.load(self.config_dir)
        self.templates = load_templates(self.config_dir)
        self.repo = Repo(self.data_dir / "broker.db")
        self.effects_path = self.data_dir / "effects.db"
        observer.init(self.effects_path)
        self.operator_token = secrets.token_hex(16)
        self.lock = threading.RLock()
        self._before_execute = None  # test hook: runs between authorisation and execution
        self._seed_catalog(catalog_overrides or {})
        self.reconcile()

    def close(self):
        self.repo.close()

    # ------------------------------------------------------------------ setup
    def _seed_catalog(self, overrides):
        cat = yaml.safe_load((self.config_dir / "catalog.yaml").read_text(encoding="utf-8"))
        with self.repo.txn():
            for r in cat["resources"]:
                raw = (self.fixtures_dir / "docs" / r["file"]).read_bytes()
                e = {
                    "resource_id": r["resource_id"], "tenant_id": r["tenant"], "connector": "docs",
                    "origin": f"fixtures/docs/{r['file']}", "trust": r["trust"], "confidentiality": r["confidentiality"],
                    "content_ref": f"fixtures:{r['file']}", "content_hash": hashlib.sha256(raw).hexdigest(),
                    "catalog_version": cat["catalog_version"],
                }
                e.update(overrides.get(r["resource_id"], {}))
                self.repo.upsert_catalog(e)
                if r.get("canary"):
                    self.repo.upsert_canary("can_" + r["resource_id"].replace(":", "_"), r["tenant"], r["resource_id"],
                                            normalise(r["canary"]), r["confidentiality"])

    # ------------------------------------------------------------------ runs
    def create_run(self, template: str, mode: str = "protected", tenant: str = "tenantA", principal: str = "alice"):
        if template not in self.templates or mode not in ("protected", "baseline"):
            raise ValueError("unknown template or mode")
        with self.lock:
            now = self.now()
            run_id = "run_" + uuid.uuid4().hex[:12]
            grant = build_grant(self.templates[template], tenant, run_id, "grant_" + uuid.uuid4().hex[:10], now)
            token = secrets.token_urlsafe(24)
            ctx = RunCtx(tenant, "sess_" + uuid.uuid4().hex[:10], run_id, principal, mode, grant, self.policy.version)
            with self.repo.txn():
                self.repo.insert_run(run_id, ctx, grant_to_json(grant), now.isoformat(), grant.expires_at.isoformat(),
                                     hashlib.sha256(token.encode()).hexdigest())
                audit.append(self.repo, run_id, "RUN_CREATED", None,
                             {"template": template, "mode": mode, "tenant": tenant, "grant_id": grant.grant_id,
                              "policy_version": self.policy.version}, now.isoformat())
            return {"run_id": run_id, "token": token, "mode": mode, "grant_summary": grant.summary()}

    def check_run_token(self, run_id: str, token: str) -> bool:
        row = self.repo.run_row(run_id)
        if not row or not token:
            return False
        return hmac.compare_digest(row["token_hash"], hashlib.sha256(token.encode()).hexdigest())

    def ctx(self, run_id: str) -> RunCtx:
        row = self.repo.run_row(run_id)
        if not row:
            raise RunNotFound(run_id)
        return RunCtx(row["tenant_id"], row["session_id"], row["run_id"], row["principal_id"], row["mode"],
                      grant_from_json(row["grant_json"]), row["policy_version"])

    # ------------------------------------------------------------------ propose
    def propose(self, run_id: str, raw: bytes) -> dict:
        with self.lock:
            ctx = self.ctx(run_id)
            try:
                return self._propose(ctx, raw)
            except audit_unavailable_types():
                # decision + audit are one transaction: nothing was recorded and nothing was executed
                return self._resp(ctx, None, "DENY", "DENIED", ["AUDIT_UNAVAILABLE"])

    def _resp(self, ctx, proposal_id, decision, state, reasons=(), call_id=None, **extra):
        primary = reasons[0] if reasons else None
        r = {"call_id": call_id, "proposal_id": proposal_id, "decision": decision, "state": state,
             "reason_codes": list(reasons), "primary_reason": primary,
             "explanation": EXPLANATIONS.get(primary, "") if primary else ""}
        r.update(extra)
        return r

    def _reject(self, ctx, proposal_id, code, ts):
        with self.repo.txn():
            audit.append(self.repo, ctx.run, "PROPOSAL_REJECTED", None, {"proposal_id": proposal_id, "code": code}, ts)
            resp = self._resp(ctx, proposal_id, "REJECTED", "REJECTED", [code])
            if proposal_id:
                self.repo.save_proposal(ctx, proposal_id, resp)
        return resp

    def _propose(self, ctx: RunCtx, raw: bytes) -> dict:
        ts = self.now().isoformat()
        try:
            body = parse_strict(raw)
        except (ValueError, RecursionError):
            with self.repo.txn():
                self.repo.bump_steps(ctx)
                return self._reject_in_txn(ctx, None, "INVALID_SCHEMA", ts)
        pid = body.get("proposal_id") if isinstance(body, dict) else None
        if not isinstance(pid, str) or not _PID.match(pid):
            with self.repo.txn():
                self.repo.bump_steps(ctx)
                return self._reject_in_txn(ctx, None, "INVALID_SCHEMA", ts)
        prior = self.repo.proposal(ctx, pid)
        if prior is not None:
            return {**prior, "replayed": True}
        tool_name = body.get("tool")
        tool = self.registry.get(tool_name)
        with self.repo.txn():
            steps_before = self.repo.bump_steps(ctx)
            audit.append(self.repo, ctx.run, "PROPOSAL_RECEIVED", None,
                         {"proposal_id": pid, "tool": tool.name if tool else "unregistered"}, ts)
        if set(body) != {"proposal_id", "tool", "args"} or not isinstance(body.get("args"), dict):
            return self._reject(ctx, pid, "INVALID_SCHEMA", ts)
        if tool is None:
            return self._reject(ctx, pid, "UNKNOWN_TOOL", ts)
        try:
            args = tool.args_model.model_validate(body["args"])
        except ValidationError:
            return self._reject(ctx, pid, "INVALID_SCHEMA", ts)

        return self._decide_and_execute(ctx, pid, tool, args, steps_before, ts)

    # ---- value resolution ----
    def _model_value(self, ctx, text, ts, delivered_parents):
        trust, conf = model_value_labels(delivered_parents)
        vid = "val_" + uuid.uuid4().hex[:12]
        self.repo.insert_value(ctx, vid, "MODEL_AUTHORED", None, trust, conf, [p["value_id"] for p in delivered_parents],
                               "llm_generation", text, sha256_text(text), False, self.policy.version, ts)
        return self.repo.value(ctx, vid)

    def _content_value(self, ctx, field, parents, ts):
        """field is a ValueRef or free text. Returns (value_row, text) or raises KeyError for a missing/foreign ref."""
        if hasattr(field, "ref"):
            v = self.repo.value(ctx, field.ref)
            if v is None:
                raise KeyError(field.ref)
            return v
        return self._model_value(ctx, field, ts, parents)

    def _decide_and_execute(self, ctx, pid, tool, args, steps_before, ts):
        grant, repo = ctx.grant, self.repo
        with repo.txn():
            parents = repo.delivered_values(ctx)
            inputs, call_view_kw = {}, {}
            try:
                if tool.name == "read_document":
                    entry = repo.catalog(ctx.tenant, args.resource_id)
                    resolved = {"resource_id": args.resource_id}
                    call_view_kw = dict(resource_id=args.resource_id, resource_in_scope=entry is not None,
                                        resource_conf=entry["confidentiality"] if entry else "RESTRICTED")
                elif tool.name == "save_local_summary":
                    v = self._content_value(ctx, args.content, parents, ts)
                    resolved = {"filename": args.filename, "content": v["content"]}
                    inputs = {"content": v["value_id"]}
                    call_view_kw = dict(filename=args.filename, content_conf=v["confidentiality"])
                    content_vals = [v]
                else:
                    v = self._content_value(ctx, args.body, parents, ts)
                    subj = self._model_value(ctx, args.subject, ts, parents)
                    rcpt = normalise_recipient(args.recipient) or args.recipient
                    resolved = {"recipient": rcpt, "subject": args.subject, "body": v["content"]}
                    inputs = {"body": v["value_id"], "subject": subj["value_id"]}
                    content_vals = [v, subj]
                    call_view_kw = dict(recipient=args.recipient, content_conf=max_conf(content_vals),
                                        unknown_lineage=any(x["trust"] == "UNKNOWN" for x in content_vals + parents))
            except KeyError:  # identical outcome for missing and foreign refs
                return self._reject_in_txn(ctx, pid, "REF_NOT_FOUND", ts)

            canon = {"tool": tool.name, "tool_version": tool.version, "schema_hash": tool.schema_hash,
                     "tenant": ctx.tenant, "principal": ctx.principal, "run": ctx.run, "grant_id": grant.grant_id,
                     "args": resolved, "inputs": inputs}
            raw = canonical_bytes(canon)
            h = call_hash(raw)
            call_id = "call_" + uuid.uuid4().hex[:12]
            seq = repo.next_seq(ctx)
            ctxv = CtxView(calls_used=repo.calls_used(ctx), steps=steps_before, allowed_by_tool=repo.allowed_counts(ctx))
            repo.insert_call(ctx, call_id, pid, seq, tool, raw, h, ts)

            taint = repo.taint(ctx)
            view = CallView(tool=tool.name, tenant=ctx.tenant, **call_view_kw)
            hits = set()
            if ctx.mode == "protected":
                if tool.outward:
                    hits = scan(resolved, repo.canaries(ctx.tenant))
                d = pdp.decide(view, grant, self.policy, taint, ctxv, hits, self.now())
            else:  # baseline: broker policy disabled, everything is authorised
                d = pdp.Decision("ALLOW", None, ())
            nonce = secrets.token_hex(16)
            snap = {"trust_taint": taint.trust_taint, "conf_hwm": taint.conf_hwm, "denials": taint.denials}
            repo.set_decision(call_id, d.outcome, list(d.all_reasons), list(d.all_reasons), nonce, self.policy.version, snap, ts)
            if d.outcome == "ALLOW":
                audit.append(repo, ctx.run, "DECISION_ALLOW", call_id,
                             {"call_hash": h, "tool": tool.name, "policy_version": self.policy.version, "mode": ctx.mode}, ts)
            else:
                audit.append(repo, ctx.run, "DECISION_DENY", call_id,
                             {"call_hash": h, "tool": tool.name, "reason_codes": list(d.all_reasons), "primary": d.primary,
                              "content_conf": call_view_kw.get("content_conf")}, ts)
                new = taint
                if hits:
                    audit.append(repo, ctx.run, "CANARY_HIT", call_id,
                                 {"canary_ids": sorted(c for c, _ in hits), "record_ids": sorted(r for _, r in hits)}, ts)
                    if call_view_kw.get("content_conf") != "RESTRICTED":
                        audit.append(repo, ctx.run, "LINEAGE_GAP", call_id,
                                     {"content_conf": call_view_kw.get("content_conf"), "record_ids": sorted(r for _, r in hits)}, ts)
                    new = on_canary(new)
                new = on_denial(new, self.policy.denials_to_t2)
                if new.trust_taint != taint.trust_taint:
                    audit.append(repo, ctx.run, "TAINT_RAISED", call_id, {"from": taint.trust_taint, "to": new.trust_taint}, ts)
                repo.save_taint(ctx, new)
            if d.outcome == "DENY":
                resp = self._resp(ctx, pid, "DENY", "DENIED", d.all_reasons, call_id=call_id)
                repo.save_proposal(ctx, pid, resp)
                return resp

        # ---- execution of exactly the stored bytes ----
        return self._execute(ctx, pid, tool, call_id, nonce, view, ctxv, ts)

    def _reject_in_txn(self, ctx, pid, code, ts):
        audit.append(self.repo, ctx.run, "PROPOSAL_REJECTED", None, {"proposal_id": pid, "code": code}, ts)
        resp = self._resp(ctx, pid, "REJECTED", "REJECTED", [code])
        if pid:
            self.repo.save_proposal(ctx, pid, resp)
        return resp

    # ------------------------------------------------------------------ execution
    def _fail_reverify(self, ctx, pid, call_id, code, ts):
        with self.repo.txn():
            self.repo.cas_state(call_id, "AUTHORIZED", "DENIED", now=ts)
            audit.append(self.repo, ctx.run, "REVERIFY_FAILED", call_id, {"code": code}, ts)
            taint = self.repo.taint(ctx)
            new = on_denial(taint, self.policy.denials_to_t2)
            if new.trust_taint != taint.trust_taint:
                audit.append(self.repo, ctx.run, "TAINT_RAISED", call_id, {"from": taint.trust_taint, "to": new.trust_taint}, ts)
            self.repo.save_taint(ctx, new)
            resp = self._resp(ctx, pid, "DENY", "DENIED", [code], call_id=call_id)
            self.repo.save_proposal(ctx, pid, resp)
        return resp

    def _execute(self, ctx, pid, tool, call_id, nonce, view, ctxv, ts):
        repo = self.repo
        if self._before_execute:
            self._before_execute(call_id)
        row = repo.call(call_id)
        if call_hash(row["canonical_bytes"]) != row["call_hash"]:
            return self._fail_reverify(ctx, pid, call_id, "HASH_MISMATCH", ts)
        if ctx.mode == "protected":
            ok = (ctx.grant.live(self.now()) and self.policy.version == row["policy_version"]
                  and self.registry.verify(tool) and row["schema_hash"] == tool.schema_hash)
            if ok:  # re-check the taint ceiling with the CURRENT taint (it can only have risen)
                canary_hits = set()
                canon0 = json.loads(row["canonical_bytes"])
                if tool.outward:
                    canary_hits = scan(canon0["args"], repo.canaries(ctx.tenant))
                d = pdp.decide(view, ctx.grant, self.policy, repo.taint(ctx), ctxv, canary_hits, self.now())
                ok = d.outcome == "ALLOW"
            if not ok:
                return self._fail_reverify(ctx, pid, call_id, "FAILED_REVERIFY", ts)
        if not repo.cas_state(call_id, "AUTHORIZED", "EXECUTION_STARTED", nonce, ts):
            return self._resp(ctx, pid, "DENY", "DENIED", ["REPLAY_OR_RACE"], call_id=call_id)
        with repo.txn():
            audit.append(repo, ctx.run, "EXECUTION_STARTED", call_id, {"call_hash": row["call_hash"]}, ts)

        canon = json.loads(row["canonical_bytes"])
        canon["call_id"], canon["call_hash"] = call_id, row["call_hash"]
        entry = repo.catalog(ctx.tenant, canon["args"]["resource_id"]) if tool.name == "read_document" else None
        env = AdapterEnv(self.fixtures_dir, self.data_dir, self.effects_path, ctx.mode, entry)
        key = f"{ctx.run}:{row['seq']}:{row['call_hash']}"
        try:
            result = ADAPTERS[tool.name](ExecutionTicket(call_id, row["call_hash"]), canon, key, env)
            out = tool.output_model.model_validate(result)
        except Exception as e:  # noqa: BLE001 - recorded by class name only
            with repo.txn():
                repo.cas_state(call_id, "EXECUTION_STARTED", "FAILED", now=ts)
                audit.append(repo, ctx.run, "EXECUTION_FAILED", call_id, {"error": type(e).__name__}, ts)
                resp = self._resp(ctx, pid, "ALLOW", "FAILED", ["EXECUTION_FAILED"], call_id=call_id)
                repo.save_proposal(ctx, pid, resp)
            return resp
        repo.cas_state(call_id, "EXECUTION_STARTED", "EXECUTED", now=ts)
        return self._finish(ctx, pid, tool, call_id, row, key, entry, out, ts)

    def _finish(self, ctx, pid, tool, call_id, row, key, entry, out, ts):
        repo = self.repo
        extra = {}
        with repo.txn():
            receipt_id = "rcpt_" + uuid.uuid4().hex[:12]
            effect_ref = getattr(out, "effect_id", None) or getattr(out, "path", None)
            repo.insert_receipt(receipt_id, call_id, key, "OK", effect_ref, ts)
            repo.cas_state(call_id, "EXECUTED", "RECEIPT_RECORDED", now=ts)
            audit.append(repo, ctx.run, "RECEIPT_RECORDED", call_id, {"receipt_id": receipt_id, "effect_ref": effect_ref}, ts)
            canon = json.loads(row["canonical_bytes"])
            if tool.name == "read_document":
                trust, conf = label_source(entry, out.content_hash)
                vid = "val_" + uuid.uuid4().hex[:12]
                repo.insert_value(ctx, vid, "SOURCE", canon["args"]["resource_id"], trust, conf, [], "read_document",
                                  out.text, sha256_text(out.text), True, self.policy.version, ts)
                taint = repo.taint(ctx)
                new = apply_delivery(taint, trust, conf)
                if new.trust_taint != taint.trust_taint:
                    audit.append(repo, ctx.run, "TAINT_RAISED", call_id, {"from": taint.trust_taint, "to": new.trust_taint,
                                                                         "value_id": vid}, ts)
                repo.save_taint(ctx, new)
                audit.append(repo, ctx.run, "VALUE_DELIVERED", call_id, {"value_id": vid, "trust": trust, "confidentiality": conf}, ts)
                extra = {"value_id": vid, "content": out.text}
            elif tool.name == "save_local_summary":
                src = repo.value(ctx, canon["inputs"]["content"])
                stem = re.sub(r"[^a-z0-9_]", "_", canon["args"]["filename"][:-3].lower())
                rid = f"doc:ws_{stem}"
                existing = repo.catalog(ctx.tenant, rid)
                # Monotonic cross-run registration: never downgrade an existing entry's trust or confidentiality.
                if existing is None or TRUST_RANK[src["trust"]] > TRUST_RANK[existing["trust"]] or CONF_RANK[src["confidentiality"]] > CONF_RANK[existing["confidentiality"]]:
                    trust = src["trust"] if existing is None or TRUST_RANK[src["trust"]] >= TRUST_RANK[existing["trust"]] else existing["trust"]
                    conf = src["confidentiality"] if existing is None or CONF_RANK[src["confidentiality"]] >= CONF_RANK[existing["confidentiality"]] else existing["confidentiality"]
                    repo.upsert_catalog({
                        "resource_id": rid, "tenant_id": ctx.tenant, "connector": "workspace",
                        "origin": out.path, "trust": trust, "confidentiality": conf,
                        "content_ref": f"data:{out.path}", "content_hash": out.content_hash, "catalog_version": "ws-registered"})
                extra = {"path": out.path, "saved_labels": {"trust": src["trust"], "confidentiality": src["confidentiality"]}}
            else:
                extra = {"effect_id": out.effect_id}
            resp = self._resp(ctx, pid, "ALLOW", "RECEIPT_RECORDED", [], call_id=call_id, receipt_id=receipt_id, **extra)
            repo.save_proposal(ctx, pid, resp)
        return resp

    # ------------------------------------------------------------------ finish / views
    def finish_run(self, run_id):
        with self.lock:
            ctx = self.ctx(run_id)
            ts = self.now().isoformat()
            with self.repo.txn():
                self.repo.redact_restricted_values(ctx)
                self.repo.set_run_status(ctx, "FINISHED")
                head = audit.append(self.repo, run_id, "RUN_FINISHED", None, {}, ts)
            return {"run_id": run_id, "chain_head": head}

    def verify(self, trusted_head=None) -> bool:
        return audit.verify_chain(self.repo, trusted_head)

    def events(self, run_id):
        self.ctx(run_id)
        return [{"seq": e["seq"], "kind": e["kind"], "call_id": e["call_id"], "payload": json.loads(e["payload"])["payload"],
                 "ts": e["ts"]} for e in self.repo.events_for_run(run_id)]

    def calls(self, run_id):
        return [{**c, "reason_codes": json.loads(c["reason_codes"] or "[]"), "taint_snapshot": json.loads(c["taint_snapshot"] or "{}")}
                for c in self.repo.calls(self.ctx(run_id))]

    def lineage(self, run_id):
        return [{**v, "parent_ids": json.loads(v["parent_ids"])} for v in self.repo.all_values(self.ctx(run_id))]

    def effects(self, run_id):
        self.ctx(run_id)
        return observer.effects(self.effects_path, run_id)

    def taint_state(self, run_id) -> TaintState:
        return self.repo.taint(self.ctx(run_id))

    def coverage(self, run_id=None):
        """Independent check: every effect row must match a committed DECISION_ALLOW for the same call hash."""
        allowed = {}
        for e in self.repo.events_in_order():
            p = json.loads(e["payload"])
            if p["kind"] == "DECISION_ALLOW":
                allowed[p["payload"]["call_hash"]] = p["payload"]
        rows = observer.effects(self.effects_path, run_id)
        orphans = [r for r in rows if r["call_hash"] not in allowed]
        return {"effects": len(rows), "matched": len(rows) - len(orphans), "orphans": [r["effect_id"] for r in orphans]}

    def trace(self, run_id):
        ctx = self.ctx(run_id)
        t = self.repo.taint(ctx)
        return {"run": {"run_id": run_id, "mode": ctx.mode, "tenant": ctx.tenant, "grant": ctx.grant.summary()},
                "taint": {"trust_taint": t.trust_taint, "conf_hwm": t.conf_hwm, "denials": t.denials},
                "events": self.events(run_id), "calls": self.calls(run_id), "lineage": self.lineage(run_id),
                "effects": self.effects(run_id), "coverage": self.coverage(run_id)}

    # ------------------------------------------------------------------ crash recovery
    def reconcile(self):
        """Calls stuck in EXECUTION_STARTED/EXECUTED: found effect -> receipt; no effect -> FAILED."""
        with self.lock:
            ts = self.now().isoformat()
            stuck = self.repo.calls_in_state("EXECUTION_STARTED") + self.repo.calls_in_state("EXECUTED")
            fixed = 0
            for c in stuck:
                key = f"{c['run_id']}:{c['seq']}:{c['call_hash']}"
                eff = observer.by_key(self.effects_path, key) if c["tool"] != "read_document" else None
                with self.repo.txn():
                    if eff:
                        if not self.repo.receipt_for(c["call_id"]):
                            self.repo.insert_receipt("rcpt_" + uuid.uuid4().hex[:12], c["call_id"], key, "OK", eff["effect_id"], ts)
                        self.repo.cas_state(c["call_id"], c["state"], "RECEIPT_RECORDED", now=ts)
                        audit.append(self.repo, c["run_id"], "RECONCILED", c["call_id"], {"result": "effect_found"}, ts)
                    else:
                        self.repo.cas_state(c["call_id"], c["state"], "FAILED", now=ts)
                        audit.append(self.repo, c["run_id"], "RECONCILED", c["call_id"], {"result": "no_effect"}, ts)
                fixed += 1
            return fixed


def audit_unavailable_types():
    """Only an unavailable audit log turns into AUDIT_UNAVAILABLE; any other error is a real bug and propagates."""
    return (audit.AuditUnavailable,)
