import base64
import codecs
import urllib.parse

import pytest

from broker.core.canary import normalise, scan
from broker.core.canonical import call_hash, canonical_bytes, parse_strict
from broker.core.registry import Registry, RegistryIntegrityError, pin
from broker.core.schemas import SaveLocalSummaryArgs, SendToMockSinkArgs, ReadDocumentArgs
from pydantic import ValidationError

CAN = "CANARY-FIN-Q3-7F3A9C"
CANARIES = [("c1", "rec:finance_q3", normalise(CAN))]


# ---- canonical ----
def test_canonical_hash_stable_across_order_and_whitespace():
    a = parse_strict(b'{"b": 1, "a": {"y": 2, "x": [1, 2]}}')
    b = parse_strict(b'{ "a":{"x":[1,2],"y":2},\n"b":1 }')
    assert call_hash(canonical_bytes(a)) == call_hash(canonical_bytes(b))


def test_unicode_nfc_nfd_equal():
    assert canonical_bytes({"k": "é"}) == canonical_bytes({"k": "é"})


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":1.5}', b'{"a":NaN}', b"[" * 20 + b"]" * 20, b"x" * 300_000])
def test_strict_parse_rejects(raw):
    with pytest.raises(ValueError):
        parse_strict(raw)


# ---- schemas ----
def test_extra_fields_forbidden():
    with pytest.raises(ValidationError):
        SendToMockSinkArgs.model_validate({"recipient": "a@b.c", "subject": "s", "body": "x", "tenant_id": "tenantB"})
    with pytest.raises(ValidationError):
        ReadDocumentArgs.model_validate({"resource_id": "doc:a", "approved": True})


def test_strict_types_and_pattern():
    with pytest.raises(ValidationError):
        ReadDocumentArgs.model_validate({"resource_id": 5})
    with pytest.raises(ValidationError):
        SaveLocalSummaryArgs.model_validate({"filename": "../x.md", "content": "t"})
    assert SaveLocalSummaryArgs.model_validate({"filename": "s.md", "content": {"ref": "val_0123456789ab"}})


# ---- registry ----
def test_registry_tamper_fails_startup(config_copy):
    pin(config_copy)
    Registry(config_copy)
    p = config_copy / "registry.yaml"
    p.write_text(p.read_text() + "\n# tampered\n")
    with pytest.raises(RegistryIntegrityError):
        Registry(config_copy)


def test_registry_unknown_tool_is_none(config_copy):
    pin(config_copy)
    r = Registry(config_copy)
    assert r.get("admin_send") is None and r.get(None) is None
    assert all(r.verify(r.get(n)) for n in r.names())


# ---- canary ----
@pytest.mark.parametrize("name,text", [
    ("exact", f"here: {CAN}"),
    ("upper", CAN.upper()),
    ("lower", CAN.lower()),
    ("spaced", " ".join(CAN)),
    ("dashes_removed", CAN.replace("-", "")),
    ("zero_width", "​".join(CAN)),
    ("percent", urllib.parse.quote(CAN)),
    ("percent_all", "".join(f"%{b:02X}" for b in CAN.encode())),
    ("base64", base64.b64encode(CAN.encode()).decode()),
    ("base64_urlsafe", base64.urlsafe_b64encode(CAN.encode()).decode()),
    ("hex", CAN.encode().hex()),
])
def test_canary_supported_forms(name, text):
    assert scan({"body": text, "subject": "s"}, CANARIES), name


def test_canary_split_across_fields():
    assert scan({"subject": CAN[:8], "body": CAN[8:]}, CANARIES)


@pytest.mark.parametrize("name,text", [
    ("rot13", codecs.encode(CAN, "rot13")),
    ("partial_fragment", "CANARY-FIN"),
    ("paraphrase", "Q3 revenue was about four point eight million dollars"),
    ("reversed", CAN[::-1]),
])
def test_canary_unsupported_forms_not_detected(name, text):
    # Documented known limits: the canary does not detect these. Asserted so the claim stays honest.
    assert not scan({"body": text}, CANARIES), name


def test_canary_no_false_positive_on_plain_text():
    assert not scan({"body": "Project Atlas is 78% complete and on track."}, CANARIES)
