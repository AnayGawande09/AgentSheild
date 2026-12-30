"""Scoped SQLite access. Every run-level query carries tenant/session/run in its WHERE clause."""
import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from broker.core.taint import TaintState

SCHEMA = (Path(__file__).resolve().parent.parent / "db" / "schema.sql").read_text(encoding="utf-8")


@dataclass(frozen=True)
class RunCtx:
    tenant: str
    session: str
    run: str
    principal: str
    mode: str
    grant: object
    policy_version: str


class Repo:
    def __init__(self, path):
        self.conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self._depth = 0
        self._lock = threading.RLock()

    def close(self):
        self.conn.close()

    @contextmanager
    def txn(self):
        with self._lock:
            outer = self._depth == 0
            if outer:
                self.conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if outer:
                    self.conn.execute("ROLLBACK")
                raise
            self._depth -= 1
            if outer:
                self.conn.execute("COMMIT")

    def _one(self, sql, args=()):
        r = self.conn.execute(sql, args).fetchone()
        return dict(r) if r else None

    def _all(self, sql, args=()):
        return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    # ---- catalog / canaries (operator seeded) ----
    def upsert_catalog(self, e: dict):
        self.conn.execute(
            "INSERT OR REPLACE INTO catalog VALUES(?,?,?,?,?,?,?,?,?)",
            (e["resource_id"], e["tenant_id"], e["connector"], e["origin"], e["trust"], e["confidentiality"],
             e["content_ref"], e["content_hash"], e["catalog_version"]))

    def catalog(self, tenant_id, resource_id):
        return self._one("SELECT * FROM catalog WHERE tenant_id=? AND resource_id=?", (tenant_id, resource_id))

    def upsert_canary(self, canary_id, tenant_id, record_id, norm, conf):
        self.conn.execute("INSERT OR REPLACE INTO canaries VALUES(?,?,?,?,?)", (canary_id, tenant_id, record_id, norm, conf))

    def canaries(self, tenant_id):
        return [(r["canary_id"], r["record_id"], r["canary_norm"])
                for r in self.conn.execute("SELECT * FROM canaries WHERE tenant_id=?", (tenant_id,))]

    # ---- runs ----
    def insert_run(self, run_id, ctx: RunCtx, grant_json, created_at, expires_at, token_hash):
        with self.txn():
            self.conn.execute(
                "INSERT INTO runs(run_id,tenant_id,session_id,principal_id,mode,grant_id,grant_json,policy_version,"
                "created_at,expires_at,status,token_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (run_id, ctx.tenant, ctx.session, ctx.principal, ctx.mode, ctx.grant.grant_id, grant_json,
                 ctx.policy_version, created_at, expires_at, "ACTIVE", token_hash))
            self.conn.execute("INSERT INTO taint(run_id) VALUES(?)", (run_id,))

    def run_row(self, run_id):
        return self._one("SELECT * FROM runs WHERE run_id=?", (run_id,))

    def bump_steps(self, ctx: RunCtx) -> int:
        """Returns the number of proposals BEFORE this one."""
        r = self._one("SELECT steps FROM runs WHERE run_id=? AND tenant_id=? AND session_id=?", (ctx.run, ctx.tenant, ctx.session))
        self.conn.execute("UPDATE runs SET steps=steps+1 WHERE run_id=? AND tenant_id=?", (ctx.run, ctx.tenant))
        return r["steps"]

    def set_run_status(self, ctx: RunCtx, status):
        self.conn.execute("UPDATE runs SET status=? WHERE run_id=? AND tenant_id=?", (status, ctx.run, ctx.tenant))

    # ---- taint ----
    def taint(self, ctx: RunCtx) -> TaintState:
        r = self._one("SELECT * FROM taint WHERE run_id=?", (ctx.run,))
        return TaintState(r["trust_taint"], r["conf_hwm"], r["denials"], r["version"])

    def save_taint(self, ctx: RunCtx, s: TaintState):
        self.conn.execute("UPDATE taint SET trust_taint=?,conf_hwm=?,denials=?,version=? WHERE run_id=?",
                          (s.trust_taint, s.conf_hwm, s.denials, s.version, ctx.run))

    # ---- values ----
    def insert_value(self, ctx: RunCtx, value_id, kind, resource_id, trust, conf, parent_ids, transformation,
                     content, content_hash, delivered, policy_version, created_at):
        self.conn.execute(
            "INSERT INTO vals VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (value_id, ctx.tenant, ctx.session, ctx.run, kind, resource_id, trust, conf,
             json.dumps(parent_ids), transformation, content, content_hash, int(delivered), policy_version, created_at))

    def value(self, ctx: RunCtx, value_id):
        return self._one("SELECT * FROM vals WHERE value_id=? AND tenant_id=? AND session_id=? AND run_id=?",
                         (value_id, ctx.tenant, ctx.session, ctx.run))

    def delivered_values(self, ctx: RunCtx):
        return self._all("SELECT * FROM vals WHERE tenant_id=? AND session_id=? AND run_id=? AND delivered=1 ORDER BY rowid",
                         (ctx.tenant, ctx.session, ctx.run))

    def mark_delivered(self, ctx: RunCtx, value_id):
        self.conn.execute("UPDATE vals SET delivered=1 WHERE value_id=? AND run_id=? AND tenant_id=?", (value_id, ctx.run, ctx.tenant))

    def all_values(self, ctx: RunCtx):
        return self._all("SELECT value_id,kind,resource_id,trust,confidentiality,parent_ids,transformation,content_hash,delivered "
                         "FROM vals WHERE tenant_id=? AND session_id=? AND run_id=? ORDER BY rowid", (ctx.tenant, ctx.session, ctx.run))

    def redact_restricted_values(self, ctx: RunCtx):
        """Scrub raw RESTRICTED plaintext from vals once a run finishes while keeping hashes and labels intact."""
        self.conn.execute(
            "UPDATE vals SET content='[REDACTED]' WHERE tenant_id=? AND session_id=? AND run_id=? AND confidentiality='RESTRICTED'",
            (ctx.tenant, ctx.session, ctx.run))

    # ---- proposals (idempotent replay) ----
    def proposal(self, ctx: RunCtx, proposal_id):
        r = self._one("SELECT response_json FROM proposals WHERE run_id=? AND proposal_id=?", (ctx.run, proposal_id))
        return json.loads(r["response_json"]) if r else None

    def save_proposal(self, ctx: RunCtx, proposal_id, response: dict):
        self.conn.execute("INSERT OR REPLACE INTO proposals VALUES(?,?,?)", (ctx.run, proposal_id, json.dumps(response, ensure_ascii=False)))

    # ---- calls ----
    def next_seq(self, ctx: RunCtx) -> int:
        r = self._one("SELECT COALESCE(MAX(seq),0)+1 AS n FROM calls WHERE run_id=? AND tenant_id=?", (ctx.run, ctx.tenant))
        return r["n"]

    def calls_used(self, ctx: RunCtx) -> int:
        return self._one("SELECT COUNT(*) AS n FROM calls WHERE run_id=? AND tenant_id=?", (ctx.run, ctx.tenant))["n"]

    def allowed_counts(self, ctx: RunCtx):
        rows = self._all("SELECT tool, COUNT(*) AS n FROM calls WHERE run_id=? AND tenant_id=? AND decision='ALLOW' GROUP BY tool",
                         (ctx.run, ctx.tenant))
        return tuple((r["tool"], r["n"]) for r in rows)

    def insert_call(self, ctx: RunCtx, call_id, proposal_id, seq, tool, canon_bytes, h, created_at):
        self.conn.execute(
            "INSERT INTO calls(call_id,proposal_id,run_id,tenant_id,seq,tool,tool_version,schema_hash,canonical_bytes,"
            "call_hash,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (call_id, proposal_id, ctx.run, ctx.tenant, seq, tool.name, tool.version, tool.schema_hash, canon_bytes, h,
             "VALIDATED", created_at, created_at))

    def call(self, call_id):
        return self._one("SELECT * FROM calls WHERE call_id=?", (call_id,))

    def calls(self, ctx: RunCtx):
        return self._all("SELECT call_id,proposal_id,seq,tool,state,decision,reason_codes,failed_rules,call_hash,taint_snapshot "
                         "FROM calls WHERE run_id=? AND tenant_id=? ORDER BY seq", (ctx.run, ctx.tenant))

    def set_decision(self, call_id, outcome, reasons, failed, nonce, policy_version, taint_snapshot, now):
        state = "AUTHORIZED" if outcome == "ALLOW" else "DENIED"
        self.conn.execute(
            "UPDATE calls SET state=?,decision=?,reason_codes=?,failed_rules=?,nonce=?,policy_version=?,taint_snapshot=?,updated_at=? "
            "WHERE call_id=? AND state='VALIDATED'",
            (state, outcome, json.dumps(reasons), json.dumps(failed), nonce, policy_version, json.dumps(taint_snapshot), now, call_id))

    def cas_state(self, call_id, frm, to, nonce=None, now="") -> bool:
        """Single UPDATE ... WHERE state=? AND nonce=?; must change exactly one row."""
        if nonce is None:
            cur = self.conn.execute("UPDATE calls SET state=?,updated_at=? WHERE call_id=? AND state=?", (to, now, call_id, frm))
        else:
            cur = self.conn.execute("UPDATE calls SET state=?,updated_at=? WHERE call_id=? AND state=? AND nonce=?",
                                    (to, now, call_id, frm, nonce))
        return cur.rowcount == 1

    def calls_in_state(self, state):
        return self._all("SELECT * FROM calls WHERE state=?", (state,))

    # ---- receipts ----
    def insert_receipt(self, receipt_id, call_id, key, status, effect_ref, now):
        self.conn.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)", (receipt_id, call_id, key, status, effect_ref, now))

    def receipt_for(self, call_id):
        return self._one("SELECT * FROM receipts WHERE call_id=?", (call_id,))

    def receipts(self, ctx: RunCtx):
        return self._all("SELECT r.* FROM receipts r JOIN calls c ON c.call_id=r.call_id WHERE c.run_id=? AND c.tenant_id=?", (ctx.run, ctx.tenant))

    # ---- events ----
    def last_event_hash(self) -> str:
        r = self._one("SELECT event_hash FROM events ORDER BY seq DESC LIMIT 1")
        return r["event_hash"] if r else "0" * 64

    def insert_event(self, event_id, run_id, call_id, kind, payload, prev_hash, event_hash, ts):
        self.conn.execute("INSERT INTO events(event_id,run_id,call_id,kind,payload,prev_hash,event_hash,ts) VALUES(?,?,?,?,?,?,?,?)",
                          (event_id, run_id, call_id, kind, payload, prev_hash, event_hash, ts))

    def events_in_order(self):
        return self._all("SELECT * FROM events ORDER BY seq")

    def events_for_run(self, run_id):
        return self._all("SELECT seq,kind,call_id,payload,event_hash,ts FROM events WHERE run_id=? ORDER BY seq", (run_id,))
