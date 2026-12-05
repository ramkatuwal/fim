# FiberMap C3 Witness Threat Model

## Trust boundary
Witness is a separate release-security authority. It never reads/writes FiberMap app DB, tenant, license, or D11 audit data.

## Protected against
- Application/VM rollback when witness remains independently administered
- Unprivileged tampering of local state
- Replay of stale receipts

## Not protected against (requires infrastructure)
- Malicious witness root administrator
- Coordinated rollback of witness + independent recovery evidence
- Physical access to witness host

## Key assumptions
- Single-active SQLite on local filesystem
- mTLS with TLS 1.3
- CMS/X.509 ECDSA P-384/SHA-384 receipts
- Fail-closed on witness unavailability, missing/stale revocation data, pin mismatch, CMS failure, and receipt-chain or authorized-identity mismatch
