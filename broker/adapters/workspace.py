import hashlib
import json
import os
import uuid
from datetime import datetime, timezone

from broker.adapters.base import effects_conn, inside, requires_ticket


@requires_ticket
def save_local_summary(call, idempotency_key, env):
    tenant, run = call["tenant"], call["run"]
    base = env.data_root / "ws" / tenant / run
    path = base / call["args"]["filename"]
    if not inside(base, path):
        raise PermissionError("path escapes workspace")
    text = call["args"]["content"]
    h = hashlib.sha256(text.encode("utf-8")).hexdigest()
    c = effects_conn(env)
    try:
        prior = c.execute("SELECT * FROM effects WHERE idempotency_key=?", (idempotency_key,)).fetchone()
        if prior:
            d = json.loads(prior["detail"])
            return {"path": d["path"], "bytes": d["bytes"], "content_hash": d["content_hash"]}
        base.mkdir(parents=True, exist_ok=True)
        if path.exists():
            raise FileExistsError("overwrite not permitted")
        tmp = path.with_suffix(".tmp-" + uuid.uuid4().hex[:8])
        data = text.encode("utf-8")
        tmp.write_bytes(data)
        os.replace(tmp, path)
        rel = path.relative_to(env.data_root).as_posix()
        c.execute(
            "INSERT INTO effects VALUES(?,?,?,?,?,?,?,?,?)",
            (uuid.uuid4().hex, idempotency_key, env.namespace, "save_local_summary", run, tenant, call["call_hash"],
             json.dumps({"path": rel, "bytes": len(data), "content_hash": h}), datetime.now(timezone.utc).isoformat()))
        return {"path": rel, "bytes": len(data), "content_hash": h}
    finally:
        c.close()
