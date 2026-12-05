# Witness Storage Schema & Transactional Guarantees

Tables (see `witness/db/schema.sql`):
- `installation_state` — profile PK, trust epoch, generation, min/high release sequence, root pin, state digest, `last_receipt_digest` authoritative chain head.
- `request_ledger` — unique (profile, client fp, request id) + unique nonce; PREPARED/COMMITTED/FAILED/CANCELLED.
- `receipt_ledger` — unique (profile, witness sequence), previous receipt digest, full signed receipt.
- `recovery_authorization` — one-use token bound to gen/state/target/approvers/expiry.
- `audit_event` — hash-chained tamper-evident history.

Guarantees:
- `BEGIN IMMEDIATE` single-writer; unique constraints prevent replay/double-advance.
- PREPARED reservation committed before external CMS signing; CMS failures leave state PREPARED and never commit. Final transaction atomically updates floor, receipt chain head, receipt ledger previous digest, idempotency and audit.
- `journal_mode=WAL`, `synchronous=FULL`, bounded busy timeout.
- SQLite online backup only; integrity_check on startup and per request.
