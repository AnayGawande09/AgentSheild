"""Execution tickets. The MAC key is process-local and never persisted.

Only pep.py mints tickets (checked by tests/security). Adapters verify them.
"""
import hmac
import hashlib
import secrets

_KEY = secrets.token_bytes(32)


def _mac(call_id: str, call_hash: str) -> str:
    return hmac.new(_KEY, f"{call_id}:{call_hash}".encode(), hashlib.sha256).hexdigest()


class ExecutionTicket:
    def __init__(self, call_id: str, call_hash: str):
        self.call_id, self.call_hash = call_id, call_hash
        self.mac = _mac(call_id, call_hash)

    def valid_for(self, call_id, call_hash) -> bool:
        return (
            isinstance(call_id, str) and isinstance(call_hash, str)
            and hmac.compare_digest(self.mac, _mac(call_id, call_hash))
            and (call_id, call_hash) == (self.call_id, self.call_hash)
        )
