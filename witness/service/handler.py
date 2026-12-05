import json, os, sqlite3, datetime, hashlib, uuid
from db.database import connect, init_schema, integrity_check, now_utc, sha256_bytes
from protocol.canonical import canonical_bytes, canonical_digest, validate_request_size
from audit.audit import append_event
from recovery.authorization import token_body, token_digest, verify_cms

MAX_REQ = 1 << 20
FAULT_POINT = os.environ.get("WITNESS_FAULT_POINT")
SLOW_POINT = os.environ.get("WITNESS_SLOW_POINT")
SLOW_SECONDS = float(os.environ.get("WITNESS_SLOW_SECONDS", "5"))

def _fault(point):
    """Deterministic injected immediate exit for fault-injection tests (exit code 77)."""
    if FAULT_POINT == point:
        os._exit(77)

def _slow(point):
    """Test-only pause used to allow an external SIGKILL at a precise protocol boundary."""
    if SLOW_POINT == point:
        import time
        time.sleep(SLOW_SECONDS)
ROLES = {"release-verifier", "state-operator", "recovery-approver", "audit-reader"}

class WitnessError(Exception):
    def __init__(self, code, status=400):
        self.code = code
        self.status = status

class Handler:
    def __init__(self, db_path, signer, root_fp, witness_identity="fibermap-witness",
                 protocol_version="fibermap-witness.v1", default_expiry_minutes=60,
                 approver_certs=None, recovery_root_cert_pem=None,
                 cert_authorizations=None):
        self.db_path = db_path
        self.signer = signer
        self.root_fp = root_fp
        self.witness_identity = witness_identity
        self.protocol_version = protocol_version
        self.default_expiry_minutes = default_expiry_minutes
        self.approver_certs = approver_certs or {}
        self.recovery_root_cert_pem = recovery_root_cert_pem
        self.cert_authorizations = cert_authorizations or {}
        conn = connect(db_path)
        init_schema(conn)
        conn.close()

    def _conn(self):
        c = connect(self.db_path)
        if not integrity_check(c):
            c.close()
            raise WitnessError("corrupt_state", 503)
        return c

    def health(self):
        return {"status": "ok", "version": "1.0.0"}

    def read_checkpoint(self, profile_id):
        conn = self._conn()
        try:
            row = conn.execute("SELECT * FROM installation_state WHERE installation_profile_id=?", (profile_id,)).fetchone()
            if not row:
                raise WitnessError("unknown_profile", 404)
            return dict(row)
        finally:
            conn.close()

    def advance(self, profile_id, req, actor_fp, role=None):
        record = self.cert_authorizations.get(actor_fp)
        if self.cert_authorizations and record is None:
            raise WitnessError("unknown_cert", 403)
        if record is not None:
            if record["status"] != "active":
                raise WitnessError("cert_not_active", 403)
            role = record["role"]
            if profile_id not in record["profile_scope"]:
                raise WitnessError("cert_profile_scope", 403)
        if role not in ("release-verifier", "state-operator"):
            raise WitnessError("forbidden_role", 403)
        try:
            validate_request_size(canonical_bytes(req), MAX_REQ)
        except ValueError as e:
            raise WitnessError(str(e), 413)
        # validate required fields
        for f in ("request_id","nonce","expected_generation","expected_state_digest","release_manifest_digest","source_manifest_digest","oci_manifest_digest","trust_epoch"):
            if f not in req:
                raise WitnessError("missing_field:" + f, 400)
        for f in ("request_id","nonce","release_manifest_digest","source_manifest_digest","oci_manifest_digest"):
            if not isinstance(req[f], str) or not req[f].strip():
                raise WitnessError("empty_field:" + f, 400)
        if type(req["expected_generation"]) is not int or req["expected_generation"] < 0:
            raise WitnessError("invalid_field:expected_generation", 400)
        if not isinstance(req["expected_state_digest"], str) or not req["expected_state_digest"].strip():
            raise WitnessError("invalid_field:expected_state_digest", 400)
        if type(req["trust_epoch"]) is not int or req["trust_epoch"] < 0:
            raise WitnessError("invalid_field:trust_epoch", 400)
        if "new_minimum_release_sequence" in req and (type(req["new_minimum_release_sequence"]) is not int
                                                       or req["new_minimum_release_sequence"] < 0):
            raise WitnessError("invalid_field:new_minimum_release_sequence", 400)
        if "oci_config_digest" in req and (not isinstance(req["oci_config_digest"], str) or not req["oci_config_digest"].strip()):
            raise WitnessError("empty_field:oci_config_digest", 400)
        if "witness_identity" in req and req["witness_identity"] != self.witness_identity:
            raise WitnessError("witness_identity_mismatch", 400)
        if "protocol_version" in req and req["protocol_version"] != self.protocol_version:
            raise WitnessError("protocol_version_mismatch", 400)
        conn = self._conn()
        prepared_exists = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM installation_state WHERE installation_profile_id=?", (profile_id,)).fetchone()
            if not row:
                conn.execute("ROLLBACK")
                raise WitnessError("unknown_profile", 404)
            if row["trust_epoch"] != req["trust_epoch"]:
                conn.execute("ROLLBACK")
                raise WitnessError("stale_trust_epoch", 409)
            # idempotency (checked before staleness so committed replays succeed)
            existing = conn.execute(
                "SELECT * FROM request_ledger WHERE profile_id=? AND client_cert_fingerprint=? AND request_id=?",
                (profile_id, actor_fp, req["request_id"])).fetchone()
            if existing:
                current_digest = canonical_digest(req)
                legacy_digest = hashlib.sha256(json.dumps(req, sort_keys=True, separators=(",", ":"),
                                                ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()
                if existing["canonical_payload_digest"] not in (current_digest, legacy_digest):
                    conn.execute("ROLLBACK")
                    raise WitnessError("idempotency_conflict", 409)
                if existing["state"] == "COMMITTED":
                    conn.execute("ROLLBACK")
                    return {"status": "committed", "receipt_digest": existing["resulting_receipt_digest"],
                            "receipt_body": existing["resulting_receipt_body"],
                            "receipt_signature": existing["resulting_receipt_signature"]}
                conn.execute("ROLLBACK")
                if existing["state"] == "PREPARED":
                    prepared_exists = True
                    conn.execute("BEGIN IMMEDIATE")
                else:
                    raise WitnessError("request_in_progress", 409)
            if row["witness_generation"] != req["expected_generation"]:
                conn.execute("ROLLBACK")
                raise WitnessError("stale_generation", 409)
            if row["current_state_digest"] != req["expected_state_digest"]:
                conn.execute("ROLLBACK")
                raise WitnessError("stale_state_digest", 409)
            # nonce uniqueness
            dup = conn.execute("SELECT 1 FROM request_ledger WHERE profile_id=? AND nonce=?", (profile_id, req["nonce"])).fetchone()
            if dup and not prepared_exists:
                conn.execute("ROLLBACK")
                raise WitnessError("nonce_reuse", 409)
            _fault("pre_prepared")
            if not prepared_exists:
                conn.execute(
                    "INSERT INTO request_ledger(profile_id, client_cert_fingerprint, request_id, nonce, canonical_payload_digest, state, created_at) VALUES (?,?,?,?,?,?,?)",
                    (profile_id, actor_fp, req["request_id"], req["nonce"], canonical_digest(req), "PREPARED", now_utc()))
            conn.execute("COMMIT")
            _fault("post_prepared")
            _slow("post_prepared")
            # build receipt
            previous_receipt_digest = row["last_receipt_digest"] or ""
            new_min = max(row["minimum_release_sequence"], req.get("new_minimum_release_sequence", row["minimum_release_sequence"]))
            new_gen = row["witness_generation"] + 1
            new_seq = row["highest_accepted_release_sequence"] + 1
            issued = datetime.datetime.now(datetime.timezone.utc)
            expires = issued + datetime.timedelta(minutes=self.default_expiry_minutes)
            body = {
                "schema": "fibermap.security-state-witness.v1",
                "requestId": req["request_id"],
                "requestNonce": req["nonce"],
                "installationProfileId": profile_id,
                "witnessIdentity": self.witness_identity,
                "releaseManifestSha256": req["release_manifest_digest"],
                "sourceManifestSha256": req["source_manifest_digest"],
                "ociManifestSha256": req["oci_manifest_digest"],
                "ociConfigSha256": req.get("oci_config_digest", ""),
                "requestDigestSha256": canonical_digest(req),
                "protocolVersion": self.protocol_version,
                "trustEpoch": row["trust_epoch"],
                "witnessGeneration": new_gen,
                "stateDigest": req["expected_state_digest"],
                "releaseSequence": new_seq,
                "witnessSequence": new_seq,
                "previousWitnessReceiptSha256": previous_receipt_digest,
                "minimumReleaseSequence": new_min,
                "witnessRootFingerprint": self.root_fp,
                "signerCertificateFingerprint": self.signer.signer_fingerprint(),
                "issuedAt": issued.isoformat(),
                "expiresAt": expires.isoformat(),
            }
            body["receiptSha256"] = canonical_digest(body)
            receipt_digest = canonical_digest(body)
            try:
                signature = self.signer.sign_cms(canonical_bytes(body))
            except Exception as e:
                raise WitnessError("cms_signing_failed", 500)
            _fault("post_signing")
            _slow("post_signing")
            # final commit
            conn2 = self._conn()
            try:
                conn2.execute("BEGIN IMMEDIATE")
                # recheck
                r2 = conn2.execute("SELECT * FROM installation_state WHERE installation_profile_id=?", (profile_id,)).fetchone()
                if r2["witness_generation"] != row["witness_generation"]:
                    conn2.execute("ROLLBACK")
                    raise WitnessError("concurrent_advance", 409)
                new_state_digest = canonical_digest({"gen": new_gen, "min": new_min, "high": new_seq,
                                                    "prev": previous_receipt_digest,
                                                    "src": req["source_manifest_digest"], "oci": req["oci_manifest_digest"]})
                conn2.execute(
                    "UPDATE installation_state SET trust_epoch=?, witness_generation=?, minimum_release_sequence=?, highest_accepted_release_sequence=?, highest_accepted_manifest_digest=?, current_state_digest=?, last_receipt_digest=?, updated_at=? WHERE installation_profile_id=?",
                    (row["trust_epoch"], new_gen, new_min, new_seq, req["release_manifest_digest"], new_state_digest, receipt_digest, now_utc(), profile_id))
                conn2.execute(
                    "INSERT INTO receipt_ledger(profile_id, witness_sequence, previous_receipt_digest, request_id, generation_before, generation_after, minimum_before, minimum_after, highest_before, highest_after, source_manifest_digest, oci_manifest_digest, release_manifest_digest, receipt_digest, receipt_body, receipt_signature, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (profile_id, new_seq, previous_receipt_digest, req["request_id"], row["witness_generation"], new_gen,
                     row["minimum_release_sequence"], new_min, row["highest_accepted_release_sequence"], new_seq,
                     req["source_manifest_digest"], req["oci_manifest_digest"], req["release_manifest_digest"],
                     receipt_digest, canonical_bytes(body).decode("utf-8"), signature, now_utc()))
                conn2.execute(
                    "UPDATE request_ledger SET state='COMMITTED', resulting_receipt_digest=?, resulting_receipt_body=?, resulting_receipt_signature=?, committed_at=? WHERE profile_id=? AND client_cert_fingerprint=? AND request_id=?",
                    (receipt_digest, canonical_bytes(body).decode("utf-8"), signature, now_utc(), profile_id, actor_fp, req["request_id"]))
                append_event(conn2, profile_id, actor_fp, req["request_id"], "advance", "success", {"new_gen": new_gen})
                conn2.execute("COMMIT")
                _fault("post_commit")
            except Exception as e:
                try:
                    conn2.execute("ROLLBACK")
                except Exception:
                    pass
                raise
            finally:
                conn2.close()
            return {"status": "committed", "receipt_digest": receipt_digest,
                    "receipt_body": canonical_bytes(body).decode("utf-8"), "receipt_signature": signature}
        except WitnessError:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise WitnessError("internal_error", 500)
        finally:
            conn.close()

    def authorize_recovery(self, token, actor_fp, row, now=None):
        required = ("token_id", "profile_id", "current_generation", "current_state_digest",
                    "target_minimum_sequence", "target_release_manifest_digest",
                    "target_oci_manifest_digest", "reason", "expiry", "approver_identities",
                    "approver_signatures", "nonce", "root_signature")
        for f in required:
            if f not in token:
                raise WitnessError("missing_token_field:" + f, 400)
        approvers = token["approver_identities"]
        if not isinstance(approvers, list) or len(set(approvers)) < 2:
            raise WitnessError("insufficient_recovery_approvers", 403)
        if actor_fp not in approvers:
            raise WitnessError("actor_not_approver", 403)
        sigs = token["approver_signatures"]
        if not isinstance(sigs, dict):
            raise WitnessError("invalid_approver_signatures", 400)
        digest_bytes = token_digest(token).encode()
        for fp in approvers:
            cert = self.approver_certs.get(fp)
            if cert is None:
                raise WitnessError("unknown_approver_identity", 403)
            if fp not in sigs or not verify_cms(sigs[fp], digest_bytes, cert):
                raise WitnessError("invalid_approver_signature", 403)
        if self.recovery_root_cert_pem is None:
            raise WitnessError("recovery_root_not_configured", 500)
        if not verify_cms(token["root_signature"], canonical_bytes(token_body(token)),
                          self.recovery_root_cert_pem, self.recovery_root_cert_pem):
            raise WitnessError("invalid_recovery_root_signature", 403)
        expiry = token["expiry"]
        current = now or now_utc()
        if expiry <= current:
            raise WitnessError("recovery_token_expired", 409)
        if token["profile_id"] != row["installation_profile_id"]:
            raise WitnessError("profile_mismatch", 409)
        if token["current_generation"] != row["witness_generation"] or token["current_state_digest"] != row["current_state_digest"]:
            raise WitnessError("stale_recovery_context", 409)

    def recover(self, profile_id, token, actor_fp, role=None):
        record = self.cert_authorizations.get(actor_fp)
        if self.cert_authorizations and record is None:
            raise WitnessError("unknown_cert", 403)
        if record is not None:
            if record["status"] != "active":
                raise WitnessError("cert_not_active", 403)
            role = record["role"]
            if profile_id not in record["profile_scope"]:
                raise WitnessError("cert_profile_scope", 403)
        if role != "recovery-approver":
            raise WitnessError("forbidden_role", 403)
        if not isinstance(token, dict):
            raise WitnessError("invalid_recovery_token", 400)
        conn = self._conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            t = conn.execute("SELECT * FROM recovery_authorization WHERE token_id=?", (token["token_id"],)).fetchone()
            if not t:
                conn.execute("ROLLBACK")
                raise WitnessError("unknown_recovery_token", 404)
            if t["consumed_at"]:
                conn.execute("ROLLBACK")
                raise WitnessError("token_already_consumed", 409)
            if t["profile_id"] != profile_id:
                conn.execute("ROLLBACK")
                raise WitnessError("profile_mismatch", 409)
            if t["token_body"] and json.loads(t["token_body"]) != token:
                conn.execute("ROLLBACK")
                raise WitnessError("token_body_mismatch", 409)
            row = conn.execute("SELECT * FROM installation_state WHERE installation_profile_id=?", (profile_id,)).fetchone()
            self.authorize_recovery(token, actor_fp, row)
            conn.execute("UPDATE recovery_authorization SET consumed_at=? WHERE token_id=?", (now_utc(), token["token_id"]))
            new_epoch = row["trust_epoch"] + 1
            conn.execute("UPDATE installation_state SET trust_epoch=?, minimum_release_sequence=?, witness_generation=?, updated_at=? WHERE installation_profile_id=?",
                         (new_epoch, token["target_minimum_sequence"], row["witness_generation"] + 1, now_utc(), profile_id))
            append_event(conn, profile_id, actor_fp, None, "recover", "success", {"token": token["token_id"], "new_epoch": new_epoch})
            conn.execute("COMMIT")
            return {"status": "recovered", "new_trust_epoch": new_epoch}
        except WitnessError:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise WitnessError("internal_error", 500)
        finally:
            conn.close()
