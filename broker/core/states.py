"""Call state machine: allowed transitions only."""

TRANSITIONS = {
    "PROPOSED": {"REJECTED", "VALIDATED"},
    "VALIDATED": {"DENIED", "AUTHORIZED"},
    "AUTHORIZED": {"EXECUTION_STARTED", "DENIED"},
    "EXECUTION_STARTED": {"EXECUTED", "FAILED", "RECEIPT_RECORDED"},
    "EXECUTED": {"RECEIPT_RECORDED"},
    "REJECTED": set(), "DENIED": set(), "FAILED": set(), "RECEIPT_RECORDED": set(),
}


def can_transition(frm: str, to: str) -> bool:
    return to in TRANSITIONS.get(frm, set())
