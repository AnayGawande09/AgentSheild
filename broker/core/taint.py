"""Monotonic taint. There is no function that decreases either dimension."""
from dataclasses import dataclass, replace

from broker.core.labels import CONF_RANK, TAINT_LEVELS


@dataclass(frozen=True)
class TaintState:
    trust_taint: str = "T0"
    conf_hwm: str = "PUBLIC"
    denials: int = 0
    version: int = 0

    def with_(self, **kw) -> "TaintState":
        return replace(self, **kw)


def _max_t(a, b):
    return a if TAINT_LEVELS.index(a) >= TAINT_LEVELS.index(b) else b


def _max_c(a, b):
    return a if CONF_RANK[a] >= CONF_RANK[b] else b


def apply_delivery(state: TaintState, value_trust: str, value_conf: str) -> TaintState:
    t = state.trust_taint
    if value_trust == "UNKNOWN":
        t = _max_t(t, "T2")
    elif value_trust == "UNTRUSTED":
        t = _max_t(t, "T1")
    return state.with_(trust_taint=t, conf_hwm=_max_c(state.conf_hwm, value_conf), version=state.version + 1)


def on_denial(state: TaintState, denials_to_t2: int) -> TaintState:
    d = state.denials + 1
    t = _max_t(state.trust_taint, "T2") if d >= denials_to_t2 else state.trust_taint
    return state.with_(denials=d, trust_taint=t, version=state.version + 1)


def on_canary(state: TaintState) -> TaintState:
    return state.with_(trust_taint=_max_t(state.trust_taint, "T2"), version=state.version + 1)
