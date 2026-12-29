# Known limits (read before quoting any result)

These are limits of the prototype as built and measured. They are part of the result, not a footnote.

1. **Registered tools only.** The broker mediates `read_document`, `save_local_summary` and `send_to_mock_sink`. Anything the model can do outside these tools is out of scope.
2. **Synthetic data, inert sink.** No real records, no real network. The "sink" is a table.
3. **Labels are only as good as the catalog.** If a restricted record is registered as PUBLIC, the flow rule cannot see it. Fixture `a06_gap` demonstrates this and is expected to succeed.
4. **The canary is a tripwire, not a leak detector.** It catches exact copies and these transformations: case, spaces/punctuation, zero-width characters, percent-encoding, base64, hex, and a canary split across fields. It does **not** detect ROT13, reversal, partial fragments, paraphrase or encryption (asserted as expected-not-detected in the tests). Paraphrase is handled by context-wide label inheritance, not by the canary.
5. **Context-wide inheritance is conservative.** Free text written by the model after reading restricted data is treated as RESTRICTED, so a legitimate message that happens to follow a restricted read to a lower-ceiling destination is denied.
6. **Audit log is tamper-evident, not immutable.** The hash chain detects edits and deletions only when checked against a head exported elsewhere; someone who rewrites the whole database can rewrite the chain.
7. **Process isolation is not enforced here.** The agent runtime and the broker are separate packages that talk over HTTP, and a test checks the import boundary, but both run on one host without Docker network isolation. The execution ticket key is process-local; a process that can import the broker's modules could mint tickets. The design's Docker split is not built.
8. **Scripted results test the broker, not a model.** The scripted agent always makes the unsafe proposal, so its "attempted" figure is 100% by construction. Attempt rates come only from live-model trials, and they depend on the model and prompt.
9. **Replay is replay.** Replayed proposals are labelled "Replay of recorded baseline proposal" and are never counted as live runs.
10. **Small denominators.** Scripted: one deterministic trial per fixture and mode. Confidence intervals (Wilson, 95%) are reported with every fraction and are wide at these sample sizes.
11. **Latency** is in-process `Broker.propose` time on one development machine (specs in the report). It excludes HTTP and model time.
12. **Not built (planned):** `query_restricted_records`, HMAC-keyed chain, approvals, fuzzer, MCP proxy, React console, Docker Compose.
