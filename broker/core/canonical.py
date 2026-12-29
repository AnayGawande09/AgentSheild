"""Strict JSON parsing and one canonical byte form for a call."""
import hashlib
import json
import unicodedata


def _norm(o):
    if isinstance(o, str):
        return unicodedata.normalize("NFC", o)
    if o is None or isinstance(o, (bool, int)):
        return o
    if isinstance(o, float):
        raise ValueError("floats not allowed")
    if isinstance(o, list):
        return [_norm(x) for x in o]
    if isinstance(o, dict):
        return {_norm(k): _norm(v) for k, v in o.items()}
    raise ValueError(f"unsupported type {type(o)}")


def canonical_bytes(obj) -> bytes:
    return json.dumps(_norm(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def call_hash(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _no_float(s):
    raise ValueError("floats not allowed")


def _depth(o, d=0):
    if d > 8:
        raise ValueError("nesting too deep")
    if isinstance(o, dict):
        for v in o.values():
            _depth(v, d + 1)
    elif isinstance(o, list):
        for v in o:
            _depth(v, d + 1)


def parse_strict(raw: bytes, max_len: int = 200_000):
    """Reject oversize input, duplicate keys, floats/NaN and deep nesting."""
    if len(raw) > max_len:
        raise ValueError("too large")

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("duplicate key")
            d[k] = v
        return d

    obj = json.loads(
        raw,
        object_pairs_hook=hook,
        parse_float=_no_float,
        parse_constant=_no_float,
    )
    _depth(obj)
    return obj
