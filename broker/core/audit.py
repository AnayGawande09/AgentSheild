"""Hash-chained audit events. Tamper-evident, not immutable: an attacker who rewrites the whole chain
can only be caught by comparing against a head exported elsewhere."""
import hashlib
import json
import sqlite3
import uuid

from broker.core.canonical import canonical_bytes

class AuditUnavailable(Exception):
    pass


_REDACT_KEYS = {"content", "body", "text", "subject"}


def redact(o):
    if isinstance(o, dict):
        return {k: ("[REDACTED]" if k in _REDACT_KEYS else redact(v)) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact(x) for x in o]
    return o


def append(repo, run_id, kind, call_id, payload, ts):
    payload = redact(payload)
    try:
        prev = repo.last_event_hash()
        body = canonical_bytes({"kind": kind, "run": run_id, "call": call_id, "payload": payload, "ts": ts})
        h = hashlib.sha256(bytes.fromhex(prev) + body).hexdigest()
        repo.insert_event(uuid.uuid4().hex, run_id, call_id, kind, body.decode("utf-8"), prev, h, ts)
    except sqlite3.Error as e:  # disk full, DB locked, ...: the surrounding transaction rolls back
        raise AuditUnavailable(type(e).__name__) from e
    return h


def verify_chain(repo, trusted_head=None) -> bool:
    prev = "0" * 64
    for ev in repo.events_in_order():
        body = ev["payload"].encode("utf-8")
        if ev["prev_hash"] != prev or hashlib.sha256(bytes.fromhex(prev) + body).hexdigest() != ev["event_hash"]:
            return False
        prev = ev["event_hash"]
    return trusted_head is None or prev == trusted_head


def parse(ev):
    return json.loads(ev["payload"])
