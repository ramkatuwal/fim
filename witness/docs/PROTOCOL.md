# Witness Protocol Reference (v1)

## Transport
- HTTPS over TLS 1.3 mutual authentication (server + client certs from approved CA).
- Client certificate maps to a server-side authorization record containing its fingerprint, role, profile scope and active/revoked/suspended status; no client-supplied role/profile claims.

## Endpoints
- `GET /health` — liveness.
- `GET /checkpoint/{profile}` — current state checkpoint.
- `POST /advance/{profile}` — two-stage PREPARED/COMMITTED advance.
- `POST /recover/{profile}` — custodial recovery token consumption.

## Request fields
`request_id`, `nonce`, `expected_generation`, `expected_state_digest`, `release_manifest_digest`, `source_manifest_digest`, `oci_manifest_digest`, `trust_epoch`, mandatory verifier-supplied `oci_config_digest`, `witness_identity`, `protocol_version`; optional `new_minimum_release_sequence`. The witness rejects identity fields that disagree with its authenticated configuration.

## Canonicalization and ingress
- Security-sensitive requests, receipts, recovery tokens and independent checkpoints use RFC 8785 JSON Canonicalization Scheme bytes via the shared `witness/protocol/canonical.py` implementation. The integrated release verifier loads that same module from its packaged witness tree.
- Object properties are sorted by UTF-16 code units; strings are serialized as UTF-8 with RFC 8785 escaping; numbers use ECMAScript binary64 serialization, including negative zero normalization and exponent thresholds.
- Requests are parsed as I-JSON before object use. Duplicate members, invalid UTF-8/Unicode, NaN/Infinity and values outside finite IEEE-754 binary64 range are rejected. JSON numbers follow binary64 parsing/serialization; protocol counter/epoch fields additionally require exact integer values in `[-9007199254740991,9007199254740991]`. Non-finite programmatic values and unsupported Python JSON types fail canonicalization.
- Wire JSON need not be canonical; every digest and signature is computed over the shared canonical byte representation after strict parsing.

## Receipt (RFC 8785 canonical JSON)
Fields: schema, requestId, requestNonce, installationProfileId, witnessIdentity, releaseManifestSha256, sourceManifestSha256, ociManifestSha256, ociConfigSha256, requestDigestSha256, protocolVersion, trustEpoch, witnessGeneration, stateDigest, releaseSequence, witnessSequence, previousWitnessReceiptSha256, minimumReleaseSequence, witnessRootFingerprint, signerCertificateFingerprint, issuedAt, expiresAt, receiptSha256.
- CMS/X.509 ECDSA-P384/SHA-384 signs the exact RFC 8785 canonical bytes. `receiptSha256` is the canonical digest before adding that member; the response/floor `receipt_digest` is the canonical digest of the full receipt object.
- `previousWitnessReceiptSha256` is read from authoritative `installation_state.last_receipt_digest`, bound into the signed receipt and persisted identically in `receipt_ledger.previous_receipt_digest`.
- Verifier expected values come from the pinned authorized release config, live checkpoint and actual request; empty or missing mandatory fields fail closed. There is no alternate-signature fallback: CMS failure prevents commitment.
- The witness-server CRL is loaded into the same TLS client trust context used for checkpoint and admission HTTPS requests, with `VERIFY_CRL_CHECK_LEAF` enabled. No separate certificate-probing connection substitutes for peer validation.
- Revoked-server-certificate failures, other TLS certificate verification failures and connection unavailability have distinct outcomes; none can produce a receipt or floor advancement.
- Duplicate keys rejected; bounded integers; expiry enforced. Existing protocol field names/schema identity remain v1; no state floor is lowered or rewritten during canonicalization correction.
