# Witness Security Administrator & Independent Custodian Manual

## Roles
- `release-verifier` — advances state (CMS receipt).
- `state-operator` — advances state under operator control.
- `recovery-approver` — custodial recovery only.
- `audit-reader` — export audit chain only.
Roles derive from client certificate identity on the server; never from request payload.

## Trust bootstrap
- Install root pin out of band, two-person verified; record fingerprint.
- Signer cert must chain to pinned root. The configured root pin is independently compared to the loaded root certificate at both witness and verifier startup. A fresh authenticated CRL is mandatory; missing, stale, expired or forged revocation data prevents witness startup and admission.

## Certificate lifecycle
- Enroll: CA issues leaf with correct EKU/SAN and CA:FALSE; bind cert fingerprint to role/profile in server config.
- Rotate: overlapping validity; revoke old cert via CRL; confirm overlap end.
- Revoke: publish signed CRL; stale/missing/invalid CRL fails closed. The systemd unit and release verifier require `--crl`.

## Backup & recovery
- Encrypted AES-GCM backup with separate passphrase/key; integrity manifest signed.
- Restore into quarantine; reconcile against independent signed high-water checkpoint.
- Recovery/downgrade requires root-signed one-use token bound to exact state and custodial approval; never reset-to-zero.

## Monitoring & audit export
- Export `audit_event` chain; verify hash continuity.
- Alert on integrity_check failures, CRL staleness, sequence conflicts, quarantines.

## Troubleshooting
See INSTALL.md. All failures are fail-closed; do not disable verification to restore service.
