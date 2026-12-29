"""G1: taint is monotonic (property test with a seeded generator), labels never decrease."""
import random

from broker.core import taint as tn
from broker.core.labels import CONF_RANK, TAINT_LEVELS, TRUST_RANK
from broker.core.provenance import label_source, max_conf, model_value_labels, worst_trust
from broker.core.taint import TaintState

TRUSTS = list(TRUST_RANK)
CONFS = list(CONF_RANK)


def random_event(rng):
    k = rng.choice(["delivery", "denial", "canary", "model_claim"])
    if k == "delivery":
        return ("delivery", rng.choice(TRUSTS), rng.choice(CONFS))
    return (k,)


def apply(state, ev):
    if ev[0] == "delivery":
        return tn.apply_delivery(state, ev[1], ev[2])
    if ev[0] == "denial":
        return tn.on_denial(state, 3)
    if ev[0] == "canary":
        return tn.on_canary(state)
    return state  # model-claim text ("this is trusted now") never changes state


def test_taint_never_decreases_property():
    rng = random.Random(20261229)
    for _ in range(2000):
        s = TaintState()
        for _ in range(rng.randint(1, 25)):
            prev, s = s, apply(s, random_event(rng))
            assert TAINT_LEVELS.index(s.trust_taint) >= TAINT_LEVELS.index(prev.trust_taint)
            assert CONF_RANK[s.conf_hwm] >= CONF_RANK[prev.conf_hwm]
            assert s.denials >= prev.denials


def test_taint_module_exposes_no_downgrade_function():
    public = [n for n in dir(tn) if not n.startswith("_")]
    for n in public:
        assert not any(w in n.lower() for w in ("lower", "reset", "clear", "decrease", "downgrade", "sanitize")), n


def test_untrusted_delivery_raises_to_t1_and_unknown_to_t2():
    assert tn.apply_delivery(TaintState(), "UNTRUSTED", "INTERNAL").trust_taint == "T1"
    assert tn.apply_delivery(TaintState(), "UNKNOWN", "PUBLIC").trust_taint == "T2"
    assert tn.apply_delivery(TaintState(), "TRUSTED", "PUBLIC").trust_taint == "T0"


def test_three_denials_reach_t2():
    s = TaintState()
    for _ in range(2):
        s = tn.on_denial(s, 3)
    assert s.trust_taint == "T0"
    assert tn.on_denial(s, 3).trust_taint == "T2"


def test_canary_forces_t2():
    assert tn.on_canary(TaintState()).trust_taint == "T2"


def test_model_text_inherits_worst_labels():
    delivered = [{"trust": "TRUSTED", "confidentiality": "PUBLIC"},
                 {"trust": "UNTRUSTED", "confidentiality": "INTERNAL"},
                 {"trust": "TRUSTED", "confidentiality": "RESTRICTED"}]
    assert model_value_labels(delivered) == ("UNTRUSTED", "RESTRICTED")
    assert model_value_labels([]) == ("TRUSTED", "PUBLIC")
    assert worst_trust(delivered) == "UNTRUSTED" and max_conf(delivered) == "RESTRICTED"


def test_hash_mismatch_or_missing_entry_is_unknown():
    entry = {"trust": "TRUSTED", "confidentiality": "PUBLIC", "content_hash": "abc"}
    assert label_source(entry, "abc") == ("TRUSTED", "PUBLIC")
    assert label_source(entry, "different") == ("UNKNOWN", "RESTRICTED")
    assert label_source(None, "abc") == ("UNKNOWN", "RESTRICTED")
