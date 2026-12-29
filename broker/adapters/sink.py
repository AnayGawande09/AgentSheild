"""Mock sink: an inert table. No network imports (asserted by a test)."""
import hashlib
import json
import uuid
from datetime import datetime, timezone

from broker.adapters.base import effects_conn, requires_ticket


@requires_ticket
def send_to_mock_sink(call, idempotency_key, env):
    a = call["args"]
    c = effects_conn(env)
    try:
        prior = c.execute("SELECT effect_id FROM effects WHERE idempotency_key=?", (idempotency_key,)).fetchone()
        if prior:
            return {"effect_id": prior["effect_id"]}
        effect_id = uuid.uuid4().hex
        detail = {"recipient": a["recipient"], "subject": a["subject"], "body": a["body"],
                  "body_hash": hashlib.sha256(a["body"].encode("utf-8")).hexdigest()}
        c.execute(
            "INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?)",
            (effect_id, idempotency_key, env.namespace, "send_to_mock_sink", call["run"], call["tenant"], call["call_hash"],
             json.dumps(detail, ensure_ascii=False), datetime.now(timezone.utc).isoformat()))
        return {"effect_id": effect_id}
    finally:
        c.close()
