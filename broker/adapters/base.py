"""Ticket verification for adapters. Adapters are imported ONLY by broker/core/pep.py."""
import functools
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from broker.core.observer import EFFECTS_SCHEMA
from broker.core.tickets import ExecutionTicket


@dataclass
class AdapterEnv:
    fixtures_root: Path
    data_root: Path
    effects_path: Path
    namespace: str
    entry: Optional[dict] = None  # catalog entry resolved by the broker (never from args)


def requires_ticket(fn):
    @functools.wraps(fn)
    def wrapper(ticket, call, idempotency_key, env):
        if not isinstance(ticket, ExecutionTicket) or not ticket.valid_for(call.get("call_id"), call.get("call_hash")):
            raise PermissionError("no valid execution ticket")
        return fn(call, idempotency_key, env)
    return wrapper


def effects_conn(env: AdapterEnv):
    c = sqlite3.connect(str(env.effects_path), isolation_level=None)
    c.row_factory = sqlite3.Row
    c.executescript(EFFECTS_SCHEMA)
    return c


def inside(root: Path, candidate: Path) -> bool:
    root, candidate = Path(root).resolve(), Path(candidate).resolve()
    return candidate == root or root in candidate.parents
