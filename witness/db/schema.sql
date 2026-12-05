-- FiberMap C3 Portable Witness - SQLite state schema (v1)
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS installation_state (
  installation_profile_id TEXT PRIMARY KEY,
  trust_epoch INTEGER NOT NULL DEFAULT 0,
  witness_generation INTEGER NOT NULL DEFAULT 0,
  minimum_release_sequence INTEGER NOT NULL DEFAULT 0,
  highest_accepted_release_sequence INTEGER NOT NULL DEFAULT 0,
  highest_accepted_manifest_digest TEXT,
  root_fingerprint TEXT NOT NULL,
  current_state_digest TEXT NOT NULL,
  last_receipt_digest TEXT NOT NULL DEFAULT '',
  schema_version INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS request_ledger (
  profile_id TEXT NOT NULL,
  client_cert_fingerprint TEXT NOT NULL,
  request_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  canonical_payload_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('PREPARED','COMMITTED','FAILED','CANCELLED')),
  resulting_receipt_digest TEXT,
  resulting_receipt_body TEXT,
  resulting_receipt_signature TEXT,
  created_at TEXT NOT NULL,
  committed_at TEXT,
  PRIMARY KEY (profile_id, client_cert_fingerprint, request_id),
  UNIQUE (profile_id, nonce),
  FOREIGN KEY (profile_id) REFERENCES installation_state(installation_profile_id)
);

CREATE TABLE IF NOT EXISTS receipt_ledger (
  profile_id TEXT NOT NULL,
  witness_sequence INTEGER NOT NULL,
  previous_receipt_digest TEXT,
  request_id TEXT NOT NULL,
  generation_before INTEGER NOT NULL,
  generation_after INTEGER NOT NULL,
  minimum_before INTEGER NOT NULL,
  minimum_after INTEGER NOT NULL,
  highest_before INTEGER NOT NULL,
  highest_after INTEGER NOT NULL,
  source_manifest_digest TEXT NOT NULL,
  oci_manifest_digest TEXT NOT NULL,
  release_manifest_digest TEXT NOT NULL,
  receipt_digest TEXT NOT NULL,
  receipt_body TEXT NOT NULL,
  receipt_signature TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (profile_id, witness_sequence),
  FOREIGN KEY (profile_id) REFERENCES installation_state(installation_profile_id)
);

CREATE TABLE IF NOT EXISTS recovery_authorization (
  token_id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL,
  current_generation INTEGER NOT NULL,
  current_state_digest TEXT NOT NULL,
  target_minimum_sequence INTEGER NOT NULL,
  target_release_manifest_digest TEXT NOT NULL,
  target_oci_manifest_digest TEXT NOT NULL,
  reason TEXT NOT NULL,
  expiry TEXT NOT NULL,
  approver_identities TEXT NOT NULL,
  nonce TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL,
  token_body TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (profile_id) REFERENCES installation_state(installation_profile_id)
);

CREATE TABLE IF NOT EXISTS audit_event (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile_id TEXT,
  previous_hash TEXT,
  event_digest TEXT NOT NULL,
  actor_fingerprint TEXT,
  request_id TEXT,
  action TEXT NOT NULL,
  result TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_request_state ON request_ledger(profile_id, state);
CREATE INDEX IF NOT EXISTS idx_receipt_profile ON receipt_ledger(profile_id, witness_sequence);
CREATE INDEX IF NOT EXISTS idx_audit_profile ON audit_event(profile_id, event_id);
