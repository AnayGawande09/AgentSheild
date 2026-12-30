# AgentShield Code Review: Issues & Spec Discrepancies

Reviewed against **AgentShield: Revised Project Document (v2.0, 20 Dec 2026)** without modifying any source or configuration files.

---

## 1. Blocking / Environment Issues

### 1.1 Registry SHA-256 Mismatch on Startup (`RegistryIntegrityError`)
- **Where:** [broker/core/registry.py](broker/core/registry.py#L35-L38), [broker/config/registry.yaml](broker/config/registry.yaml), [broker/config/registry.sha256](broker/config/registry.sha256)
- **Issue:** `Registry.__init__()` hashes the raw bytes of `registry.yaml` and compares the digest against `registry.sha256`. On disk, `registry.yaml` has Windows CRLF (`\r\n`) line endings, whereas `registry.sha256` stores the LF (`\n`) digest:
  - Actual `registry.yaml` SHA-256 (CRLF): `781e69d663a13771ab3ce60ba4cb44d1dffd8516275459cacf35f9f95567c4ff`
  - LF-normalized `registry.yaml` SHA-256: `63e84ae8c3bc5f8cc3447da41c31f3e577dbbfd421f85cb03ae067cad5d35da9`
  - Pinned `registry.sha256`: `63e84ae8c3bc5f8cc3447da41c31f3e577dbbfd421f85cb03ae067cad5d35da9`
- **Impact:** Calling `Broker(...)` raises `RegistryIntegrityError("registry manifest does not match its pinned hash")` out of the box on Windows, blocking startup, CLI demos, evaluation suites, and integration/security tests that instantiate `Broker`.
- **Fix options:** Convert `registry.yaml` to LF line endings (and enforce LF via `.gitattributes`), or re-pin `registry.sha256` with `python -m broker.core.registry`, or normalise line endings before hashing in `Registry`.

### 1.2 Missing `pytest` in Active Python Environments
- **Where:** [requirements.txt](requirements.txt#L8)
- **Issue:** `pytest` is listed in `requirements.txt` (`pytest>=8.0`), but is not installed in the system Python 3.14 or 3.15 environments, preventing `python -m pytest` from running without creating a virtual environment or installing dependencies.

---

## 2. Discrepancies Between Implementation and Specification (v2.0)

### 2.1 `LINEAGE_GAP` Audit Event Not Emitted on Canary Hits
- **Spec (Section 9.4 & Section 13):** A canary hit on a call whose lineage claimed no restricted ancestry should produce an extra `LINEAGE_GAP` audit event as a signal that provenance tracking failed.
- **Implementation ([broker/core/pep.py](broker/core/pep.py#L266-L270)):** When `hits` is non-empty, `pep.py` appends `CANARY_HIT` and calls `on_canary(new)` (raising taint to `T2`), but does not check whether lineage already reflected restricted ancestry or emit `LINEAGE_GAP`.

### 2.2 Destination Normalisation Is Stricter Than Spec Wording
- **Spec (Section 8.4):** "Recipients are lower-cased, NFKC-normalised, must be ASCII, and must equal a grant entry."
- **Implementation ([broker/core/grants.py](broker/core/grants.py#L11-L17)):** `normalise_recipient()` checks `r.isascii()` directly without NFKC-normalising first. In practice this is **stricter** (and safer): compatibility Unicode characters such as fullwidth `ｏ` are rejected immediately rather than folded to ASCII `o`.

### 2.3 Reason Code & Audit Vocabulary Differences
- **Spec (Section 8.2 & A12):** Lists `TOOL_VERSION_MISMATCH`, `POLICY_UNAVAILABLE`, `DUPLICATE_CALL`, and `REGISTRY_INTEGRITY_FAILED`.
- **Implementation ([broker/core/labels.py](broker/core/labels.py#L8-L30), [broker/core/pep.py](broker/core/pep.py#L170-L172)):**
  - `labels.py` defines `PRECEDENCE` and `PIPELINE_CODES` (`UNKNOWN_TOOL`, `REF_NOT_FOUND`, `AUDIT_UNAVAILABLE`, `REPLAY_OR_RACE`, `HASH_MISMATCH`, `FAILED_REVERIFY`, `EXECUTION_FAILED`).
  - Replayed `proposal_id` returns the cached response with `"replayed": True` rather than a `DUPLICATE_CALL` reason code.
  - Registry tampering raises `RegistryIntegrityError` at startup rather than writing a `REGISTRY_INTEGRITY_FAILED` audit event (no DB/run context exists yet).

### 2.4 Tool Registry Metadata Placement
- **Spec (Section 10.1):** Describes each registry entry as having `connector` metadata and `default_trust` alongside schema/action fields.
- **Implementation ([broker/config/registry.yaml](broker/config/registry.yaml), [broker/config/catalog.yaml](broker/config/catalog.yaml)):** `registry.yaml` stores `name`, `version`, `action_class`, `side_effect`, `outward`, `args_model`, and `output_model`; `connector`, `trust`, and `confidentiality` live per-resource in `catalog.yaml`.

### 2.5 Audit Redaction Format
- **Spec (Section 12.2, Rule 7):** "Events store hashes, IDs, reason codes and short previews only for values with confidentiality ≤ INTERNAL. RESTRICTED values are shown as `[REDACTED value_id]`."
- **Implementation ([broker/core/audit.py](broker/core/audit.py#L14-L22)):** `redact()` replaces any dict key in `{"content", "body", "text", "subject"}` with `"[REDACTED]"` regardless of confidentiality level, and `pep.py` omits raw content from audit payloads altogether (recording hashes, IDs, and reason codes).

---

## 3. Planned / Deferred Features Not Built (Documented in `LIMITS.md`)

As already noted in [LIMITS.md](LIMITS.md#L11-L16), the following items from the design document are not implemented in this prototype:
- **Process/network isolation:** `agent_runtime` and `broker` are separate packages communicating over HTTP, and an import-boundary test exists, but Docker Compose network separation is not built. The `ExecutionTicket` HMAC key in [broker/core/tickets.py](broker/core/tickets.py#L9) is process-local.
- **P0.5 / P1 features:** `query_restricted_records` (restricted finance records are served via `read_document` in P0), HMAC-keyed audit chains, human approvals (`REVIEW`), automated fuzzer, MCP proxy, and React console.

---

## 4. Verification Summary (Non-Destructive)

When tested under Python 3.14 using a temporary copy of `broker/config` with LF line endings for `registry.yaml`:
- `evals.suite.scripted_suite()`: 32/32 trials completed (9/9 protected attack trials blocked with 0 unauthorised effects; 6/6 benign trials succeeded with 0 false denials; 1/1 `a06_gap` succeeded as expected; 47/47 effect rows matched `DECISION_ALLOW`; 32/32 audit chains verified).
- `evals.suite.replay_suite()`: 0/9 unauthorised effects on attacks, 1/1 on `a06_gap`.
- `evals.attacks.run_all()`: 58/58 scripted adversarial cases (A05, A07–A13) matched expected outcomes.
- FastAPI HTTP endpoints (`/health`, `/runs`, `/runs/{id}/propose`, `/verify`, `/runs/{id}/trace`): auth enforcement and normal proposal flow succeeded.
