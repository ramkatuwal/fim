# FiberMap C3 Witness — Installation, Upgrade & Operations

## Supported baseline
- Linux x86-64 physical or virtual machine, local filesystem (ext4/xfs), systemd.
- Python 3.12+, OpenSSL 3.x, `cryptography` 41+, SQLite 3.45+.
- No public internet required; private isolated management network for mTLS.

## Install
1. Validate OS/dependencies: `python3 --version`, `openssl version`.
2. Create service user and protected dirs: `bash witness/packaging/install.sh` (root only).
3. Bootstrap trust: place CA, fresh signed CRL, server cert/key, signer cert/key, roles, authorized config with pinned digest, and root pin in `/etc/fibermap-witness/` as root-owned `0600`; never bundle secrets in the package.
4. Initialize DB: service first run applies schema v3 (`witness/db/schema.sql`).
5. Start: `systemctl enable --now fibermap-witness`. Verify `GET /health`.

## Non-root + filesystem
- Service runs as `fibermap-witness`; state dir `0750`, DB files `0600`.
- systemd unit sets `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, `ReadOnlyPaths`, `ReadWritePaths=/var/lib/fibermap-witness`, syscall filters.

## Upgrade
- Verify package signature/digest, check schema compatibility, back up encrypted state, stop service, install new version, run migrations, restart, verify health and floor preservation.
- Security floor is NEVER reduced by package rollback; a package downgrade that requires an older schema is blocked unless state is compatible.

## Uninstall
- `systemctl disable --now fibermap-witness`; package removal preserves `/var/lib/fibermap-witness` state, manifests, backups and trust identity. Destructive retirement is a separately authorized procedure and is not executed by uninstall.

## Operations
- Health: `GET /health`; diagnostics via audit export and `PRAGMA integrity_check`.
- Monitoring: alert on integrity failures, CRL staleness, witness unavailability, quorum conflicts.
- Backup: AES-GCM encrypted, no plaintext fallback (`witness/backup/backup.py`).
- Recovery: quarantine restore, reconcile with independent signed checkpoint; one-use recovery tokens with custodial approval.
- Certificates: enroll/rotate/revoke via CA; a fresh authenticated CRL is mandatory at startup and checked at TLS and CMS boundaries.

## Troubleshooting
- `corrupt_state` -> DB/WAL corruption: quarantine and restore from verified backup.
- `stale_generation` / `nonce_reuse` -> expected concurrency/replay protection.
- CRL errors -> refresh revocation data; fail-closed is correct.
