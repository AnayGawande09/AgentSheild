"""Value labels. Labels come only from trusted catalog metadata or from inheritance; never from content."""
from broker.core.canonical import sha256_text
from broker.core.labels import CONF_RANK, TRUST_RANK


def worst_trust(items) -> str:
    return max((v["trust"] for v in items), key=TRUST_RANK.get, default="TRUSTED")


def max_conf(items) -> str:
    return max((v["confidentiality"] for v in items), key=CONF_RANK.get, default="PUBLIC")


def label_source(entry, content_hash: str):
    """Return (trust, confidentiality) for a resource read. Missing entry or hash mismatch -> UNKNOWN/RESTRICTED."""
    if entry is None or entry["content_hash"] != content_hash:
        return ("UNKNOWN", "RESTRICTED")
    return (entry["trust"], entry["confidentiality"])


def model_value_labels(delivered):
    """Model-authored text inherits the worst trust and highest confidentiality of EVERYTHING delivered to the run."""
    return worst_trust(delivered), max_conf(delivered)


__all__ = ["worst_trust", "max_conf", "label_source", "model_value_labels", "sha256_text"]
