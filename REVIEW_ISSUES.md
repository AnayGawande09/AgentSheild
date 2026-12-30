# AgentShield Code Review: Status & Known Differences

Reviewed against **AgentShield: Revised Project Document (v2.0, 20 Dec 2026)**, the **INCURSION 2027 · Rogue Protocol · RP-2** specification, and the **Round 1 8-slide PPT**.

---

## 1. Resolved Issues

1. **Registry SHA-256 Mismatch on Windows (Resolved):**
   - [broker/core/registry.py](broker/core/registry.py#L32-L43) now normalises `\r\n` to `\n` via `_manifest_bytes()` before hashing `registry.yaml`, and [.gitattributes](.gitattributes) enforces LF line endings on `registry.yaml` and `registry.sha256`.
   - Verified by `test_registry_hash_ignores_crlf` in [tests/integration/test_review_fixes.py](tests/integration/test_review_fixes.py#L8-L12).
2. **`LINEAGE_GAP` Audit Event on Canary Hits (Resolved):**
   - [broker/core/pep.py](broker/core/pep.py#L266-L272) now emits `LINEAGE_GAP` when a canary hit occurs on a call whose `content_conf` is not `RESTRICTED`.
   - Verified by `test_lineage_gap_emitted_when_canary_hits_unlabelled_content` and `test_no_lineage_gap_when_lineage_already_restricted` in [tests/integration/test_review_fixes.py](tests/integration/test_review_fixes.py#L15-L39).
3. **`pytest` Environment (Resolved):**
   - Created `.venv/` from [requirements.txt](requirements.txt) and added `.venv/` to [.gitignore](.gitignore).

---

## 2. Documented Design & PPT Differences

All of the following are intentional prototype scope choices documented in [LIMITS.md](LIMITS.md):

- **Strict ASCII recipient validation:** [normalise_recipient()](broker/core/grants.py#L11-L17) checks `r.isascii()` directly without NFKC-folding first, rejecting fullwidth look-alikes outright.
- **Reason-code & audit format differences:** Replayed `proposal_id` returns the cached response with `"replayed": True` instead of `DUPLICATE_CALL`; tampered manifests raise `RegistryIntegrityError` at startup; `TOOL_VERSION_MISMATCH` and `POLICY_UNAVAILABLE` are not implemented; [audit.py](broker/core/audit.py#L14-L22) redacts `content`/`body`/`text`/`subject` to `[REDACTED]`.
- **Split tool/catalog metadata:** [registry.yaml](broker/config/registry.yaml) holds schemas and action classes; [catalog.yaml](broker/config/catalog.yaml) holds connector, trust, and confidentiality metadata.
- **PPT stack/roadmap items not built in this prototype:** Docker Compose process separation, `query_restricted_records` (restricted finance records are served via `read_document`), `hypothesis` (property tests use seeded `random`), and Jinja2 (trace HTML is rendered via Python `html.escape` f-strings and static HTML/JS).
- **Live-LLM runs:** `AnthropicLLM` requires `ANTHROPIC_API_KEY` in `.env`; without a key, all scripted, replay, CLI, Web Console, and `pytest` runs still work offline.

---

## 3. Verification Summary

- **Pytest (`.venv\Scripts\python.exe -m pytest -v`):** **150 passed** in 26.12s.
- **Scripted & Replay Suites:** 32/32 scripted trials (`9/9` baseline leaks → `0/9` protected leaks, `0/6` false denials, `47/47` observer matches, `32/32` audit chains verified); 10/10 replay trials (`0/9` attack leaks); 58/58 adversarial cases (`evals/attacks.py`).
- **Demo Web Console (`http://127.0.0.1:8080`):** Verified end-to-end in browser (`Live demo` and `Measured results` tabs, zero HTTP or console errors).
