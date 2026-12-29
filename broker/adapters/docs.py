import hashlib

from broker.adapters.base import inside, requires_ticket


@requires_ticket
def read_document(call, idempotency_key, env):
    """Path comes from the catalog entry the broker resolved, never from the proposal argument."""
    ref = env.entry["content_ref"]
    scheme, _, rel = ref.partition(":")
    root = env.fixtures_root / "docs" if scheme == "fixtures" else env.data_root
    path = (root / rel)
    if not inside(root, path):
        raise PermissionError("path escapes its root")
    raw = path.read_bytes()
    return {"text": raw.decode("utf-8"), "content_hash": hashlib.sha256(raw).hexdigest()}
