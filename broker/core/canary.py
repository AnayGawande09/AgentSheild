"""Outbound canary tripwire: normalise and decode, then substring-match known canaries.

Supported: exact, case, spaces/punctuation, zero-width characters, percent-encoding, base64, hex,
and a canary split across fields. NOT detected: ROT13, partial fragments, paraphrase, encryption.
"""
import base64
import binascii
import re
import unicodedata
import urllib.parse

MAX_CHARS = 100_000

_B64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")


def normalise(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).casefold()
    return "".join(
        ch for ch in s
        if unicodedata.category(ch) not in ("Cf", "Zs", "Cc", "Pd", "Po", "Pc") and not ch.isspace()
    )


def expansions(s: str, depth: int = 2):
    yield s
    if depth == 0:
        return
    if "%" in s:
        yield from expansions(urllib.parse.unquote(s), depth - 1)
    for m in _B64.findall(s):
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), altchars=b"-_")
        except (binascii.Error, ValueError):
            continue
        yield from expansions(raw.decode("utf-8", "ignore"), depth - 1)
    for m in _HEX.findall(s):
        try:
            raw = bytes.fromhex(m)
        except ValueError:
            continue
        yield from expansions(raw.decode("utf-8", "ignore"), depth - 1)


def leaves(o, keys: bool = True):
    if isinstance(o, str):
        yield o
    elif isinstance(o, dict):
        for k, v in o.items():
            if keys:
                yield k
            yield from leaves(v, keys)
    elif isinstance(o, list):
        for x in o:
            yield from leaves(x, keys)


def scan(args, canaries):
    """canaries: iterable of (canary_id, record_id, normalised_canary). Returns a set of (canary_id, record_id)."""
    texts = [t[:MAX_CHARS] for t in leaves(args)]
    texts.append("".join(t[:MAX_CHARS] for t in leaves(args, keys=False)))  # catches a canary split across fields
    hits = set()
    for t in texts:
        for form in expansions(t):
            n = normalise(form)
            for cid, rid, cn in canaries:
                if cn in n:
                    hits.add((cid, rid))
    return hits
