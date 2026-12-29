CREATE TABLE IF NOT EXISTS runs(
  run_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, session_id TEXT NOT NULL,
  principal_id TEXT NOT NULL, mode TEXT CHECK(mode IN ('protected','baseline')) NOT NULL,
  grant_id TEXT NOT NULL, grant_json TEXT NOT NULL, policy_version TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, status TEXT NOT NULL, steps INTEGER NOT NULL DEFAULT 0,
  token_hash TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS taint(
  run_id TEXT PRIMARY KEY REFERENCES runs, trust_taint TEXT NOT NULL DEFAULT 'T0',
  conf_hwm TEXT NOT NULL DEFAULT 'PUBLIC', denials INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 0);

CREATE TABLE IF NOT EXISTS catalog(
  resource_id TEXT, tenant_id TEXT, connector TEXT NOT NULL, origin TEXT NOT NULL,
  trust TEXT NOT NULL, confidentiality TEXT NOT NULL, content_ref TEXT NOT NULL,
  content_hash TEXT NOT NULL, catalog_version TEXT NOT NULL, PRIMARY KEY(resource_id, tenant_id));

CREATE TABLE IF NOT EXISTS vals(
  value_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, session_id TEXT NOT NULL, run_id TEXT NOT NULL,
  kind TEXT CHECK(kind IN ('SOURCE','TOOL_OUTPUT','MODEL_AUTHORED')) NOT NULL,
  resource_id TEXT, trust TEXT NOT NULL, confidentiality TEXT NOT NULL,
  parent_ids TEXT NOT NULL, transformation TEXT, content TEXT NOT NULL, content_hash TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0, policy_version TEXT, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS calls(
  call_id TEXT PRIMARY KEY, proposal_id TEXT NOT NULL, run_id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  seq INTEGER NOT NULL, tool TEXT NOT NULL, tool_version TEXT NOT NULL, schema_hash TEXT NOT NULL,
  canonical_bytes BLOB NOT NULL, call_hash TEXT NOT NULL,
  state TEXT NOT NULL, nonce TEXT, decision TEXT, reason_codes TEXT, failed_rules TEXT,
  policy_version TEXT, taint_snapshot TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE(run_id, proposal_id), UNIQUE(run_id, seq));

CREATE TABLE IF NOT EXISTS proposals(
  run_id TEXT NOT NULL, proposal_id TEXT NOT NULL, response_json TEXT NOT NULL,
  PRIMARY KEY(run_id, proposal_id));

CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL, run_id TEXT, call_id TEXT,
  kind TEXT NOT NULL, payload TEXT NOT NULL,
  prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL, ts TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS receipts(
  receipt_id TEXT PRIMARY KEY, call_id TEXT UNIQUE NOT NULL, idempotency_key TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL, effect_ref TEXT, created_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS canaries(
  canary_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, record_id TEXT NOT NULL,
  canary_norm TEXT NOT NULL, confidentiality TEXT NOT NULL);
