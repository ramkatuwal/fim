import os, tempfile, sys, json, hashlib, subprocess, datetime as dt, importlib.util, copy
sys.path.insert(0, "/opt/FIM/witness")
from protocol.canonical import canonical_bytes, canonical_digest

VERIFIER = "/opt/FIM/scripts/release/witness-aware-verifier.py"
spec = importlib.util.spec_from_file_location("wav", VERIFIER)
wav = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wav)

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

d = tempfile.mkdtemp()

ca_key = ec.generate_private_key(ec.SECP384R1())
ca = (x509.CertificateBuilder()
      .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-ca")]))
      .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-ca")]))
      .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
      .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
          content_commitment=False, key_encipherment=False, data_encipherment=False,
          key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
      .sign(ca_key, hashes.SHA384()))
root_pem = os.path.join(d, "root.pem")
open(root_pem, "wb").write(ca.public_bytes(serialization.Encoding.PEM))

signer_key = ec.generate_private_key(ec.SECP384R1())
signer = (x509.CertificateBuilder()
          .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-signer")]))
          .issuer_name(ca.subject).public_key(signer_key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
          .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
          .sign(ca_key, hashes.SHA384()))
signer_pem = os.path.join(d, "signer.pem")
open(signer_pem, "wb").write(signer.public_bytes(serialization.Encoding.PEM))
signer_key_pem = os.path.join(d, "signer.key")
open(signer_key_pem, "wb").write(signer_key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

root_fp = "sha256:" + hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
signer_fp = "sha256:" + hashlib.sha256(signer.public_bytes(serialization.Encoding.DER)).hexdigest()


def make_receipt(seq=1, gen=1, rid="req-1", nonce="nonce-1", prev="", relseq=10, epoch=1,
                 manifest="rel-manifest-1", src="q011-source", oci="oci-manifest-1",
                 ocicfg="oci-config-1", rdigest="rdigest-1", proto="fibermap-witness.v1",
                 state="state-1", minseq=1, expires_in_min=60):
    r = {
        "schema": wav.RECEIPT_SCHEMA,
        "requestId": rid, "requestNonce": nonce,
        "installationProfileId": "profile-alpha", "witnessIdentity": "witness-node-1",
        "releaseManifestSha256": manifest, "sourceManifestSha256": src,
        "ociManifestSha256": oci, "ociConfigSha256": ocicfg,
        "requestDigestSha256": rdigest, "protocolVersion": proto, "trustEpoch": epoch,
        "witnessGeneration": gen, "stateDigest": state, "releaseSequence": relseq,
        "witnessSequence": seq, "minimumReleaseSequence": minseq, "previousWitnessReceiptSha256": prev,
        "witnessRootFingerprint": root_fp, "signerCertificateFingerprint": signer_fp,
        "issuedAt": (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat(),
        "expiresAt": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=expires_in_min)).isoformat(),
    }
    r["receiptSha256"] = canonical_digest(r)
    return r


def expected_for(receipt):
    return {k: receipt[k] for k in wav.BINDING_FIELDS}


def cms_ok(receipt):
    body_b = canonical_bytes(receipt)
    rp = os.path.join(d, "body-" + hashlib.sha256(body_b).hexdigest()[:10] + ".json")
    with open(rp, "wb") as f:
        f.write(body_b)
    sig = rp + ".der"
    subprocess.run(["openssl", "cms", "-sign", "-binary", "-inform", "DER", "-in", rp,
                    "-signer", signer_pem, "-inkey", signer_key_pem,
                    "-out", sig, "-outform", "DER", "-nodetach"], check=True)
    out = rp + ".out"
    vr = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sig,
                         "-content", rp, "-CAfile", root_pem, "-certfile", signer_pem,
                         "-out", out, "-purpose", "any"], capture_output=True, text=True)
    assert vr.returncode == 0, vr.stderr
    return True


def expect_reject(label, fn, reason):
    try:
        fn()
        print(label + ": FAIL (accepted)")
        sys.exit(1)
    except wav.ContinuityReject as e:
        assert str(e) == reason, "%s got %s expected %s" % (label, e, reason)
        print(label + ": PASS (rejected: %s)" % e)
    except wav.BindingReject as e:
        assert str(e) == reason, "%s got %s expected %s" % (label, e, reason)
        print(label + ": PASS (rejected: %s)" % e)


results = []

# --- Replay protection ---
base = make_receipt(seq=1, prev="")
assert wav.validate_receipt_bindings(base, expected_for(base))
assert cms_ok(base)

# previously valid receipt reused for new request (different floor already has this rid)
floor_after_1 = {
    "schema": "fibermap.witness-floor.v1", "profileId": "profile-alpha",
    "requestId": base["requestId"], "requestNonce": base["requestNonce"],
    "requestDigestSha256": base["requestDigestSha256"], "witnessSequence": 1,
    "witnessGeneration": 1, "witnessReceiptSha256": canonical_digest(base),
    "witnessReceipt": base, "trustEpoch": 1, "minimumReleaseSequence": 1,
    "releaseSequence": 10, "releaseManifestSha256": "rel-manifest-1", "quarantined": False,
}
floor_after_2 = dict(floor_after_1)
floor_after_2.update(requestId="req-2", requestNonce="nonce-2", requestDigestSha256="rdigest-2",
                     witnessSequence=2, witnessGeneration=2,
                     witnessReceiptSha256="receipt-sha-2", releaseSequence=11)
expect_reject("R01 replay previously valid receipt after advance",
              lambda: wav.validate_replay_and_continuity(base, floor_after_2), "witness_sequence_rollback")

# same request ID changed payload
r_sameid = make_receipt(seq=2, rid="req-1", nonce="nonce-2", prev=canonical_digest(base))
assert cms_ok(r_sameid)
expect_reject("R02 same request ID changed payload",
              lambda: wav.validate_replay_and_continuity(r_sameid, floor_after_1), "request_id_reuse")

# reused nonce for different request
r_samenonce = make_receipt(seq=2, rid="req-2", nonce="nonce-1", prev=canonical_digest(base))
assert cms_ok(r_samenonce)
expect_reject("R03 reused nonce different request",
              lambda: wav.validate_replay_and_continuity(r_samenonce, floor_after_1), "nonce_reuse")

# identical retry -> original receipt returned
retry = wav.validate_replay_and_continuity(base, floor_after_1)
assert retry["retry"] is True and retry["receipt"]["requestId"] == "req-1"
print("R04 identical retry returns original committed receipt: PASS")

# receipt from another installation profile
r_other = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base))
r_other["installationProfileId"] = "profile-bravo"
r_other["receiptSha256"] = canonical_digest({k: v for k, v in r_other.items() if k != "receiptSha256"})
expect_reject("R05 receipt from another profile",
              lambda: wav.validate_replay_and_continuity(r_other, floor_after_1), "profile_mismatch")

# expired receipt
r_exp = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base), expires_in_min=-2)
assert cms_ok(r_exp)
expect_reject("R06 expired receipt",
              lambda: wav.validate_receipt_bindings(r_exp, expected_for(r_exp)), "receipt_not_currently_valid")

# --- Monotonic continuity (correctly signed) ---
def cont_case(label, receipt_mutator, reason):
    r = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base))
    receipt_mutator(r)
    r["receiptSha256"] = canonical_digest({k: v for k, v in r.items() if k != "receiptSha256"})
    assert cms_ok(r)
    expect_reject(label, lambda: wav.validate_replay_and_continuity(r, floor_after_1), reason)

cont_case("C01 stale witness generation", lambda r: r.update(witnessGeneration=0), "witness_generation_rollback")
cont_case("C02 witness sequence rollback", lambda r: r.update(witnessSequence=1), "witness_sequence_rollback")
cont_case("C03 wrong previous receipt digest", lambda r: r.update(previousWitnessReceiptSha256="wrong-prev"), "previous_receipt_mismatch")
cont_case("C04 unexpected trust epoch", lambda r: r.update(trustEpoch=99), "trust_epoch_mismatch")
cont_case("C05 release below minimum", lambda r: r.update(releaseSequence=0), "release_below_minimum")
cont_case("C06 release sequence conflict", lambda r: r.update(releaseSequence=10, releaseManifestSha256="conflicting-manifest"), "release_sequence_conflict")
# state digest is a binding field; check via bindings
r_state = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base), state="wrong-state")
assert cms_ok(r_state)
expect_reject("C07 wrong expected state digest (binding)",
              lambda: wav.validate_receipt_bindings(r_state, expected_for(make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base)))),
              "stateDigest")
# Q011 source / OCI identity binding
r_src = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base), src="q011-source-EVIL")
r_oci = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base), oci="oci-manifest-EVIL")
r_oci_cfg = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base), ocicfg="oci-config-EVIL")
good_expected = expected_for(make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base)))
for label, r, field in [("C08 Q011 source mismatch", r_src, "sourceManifestSha256"),
                        ("C09 OCI manifest mismatch", r_oci, "ociManifestSha256"),
                        ("C10 OCI config mismatch", r_oci_cfg, "ociConfigSha256")]:
    assert cms_ok(r)
    expect_reject(label, lambda rr=r, f=field: wav.validate_receipt_bindings(rr, good_expected), field)

# --- Remaining CP5-B coverage (binding fields) ---
good = make_receipt(seq=2, rid="req-2", nonce="nonce-2", prev=canonical_digest(base))
ge = expected_for(good)
for label, field, bad in [
    ("B07 canonical request digest", "requestDigestSha256", "rdigest-wrong"),
    ("B08 protocol version", "protocolVersion", "witness.v2"),
    ("B09 trust epoch", "trustEpoch", 77),
    ("B10 generation", "witnessGeneration", 55),
    ("B11 release sequence", "releaseSequence", 42),
]:
    r = dict(good); r[field] = bad
    r["receiptSha256"] = canonical_digest({k: v for k, v in r.items() if k != "receiptSha256"})
    assert cms_ok(r)
    expect_reject(label, lambda rr=r: wav.validate_receipt_bindings(rr, ge), field)

# --- Verifier-local persistence failure ---
floor_path = os.path.join(d, "witness-floor.json")
r_commit = make_receipt(seq=1, prev="")
fl = wav.reconcile_local_floor(floor_path, r_commit, expected_for(r_commit))
assert fl["witnessSequence"] == 1
print("P00 initial floor commit: PASS")

# path unavailable
try:
    wav.reconcile_local_floor(os.path.join(d, "missing-dir", "floor.json"),
                              make_receipt(seq=2, rid="req-2", nonce="n2", prev=canonical_digest(r_commit)),
                              expected_for(make_receipt(seq=2, rid="req-2", nonce="n2", prev=canonical_digest(r_commit))),
                              injected_failure="path_unavailable")
    print("P01 path unavailable: FAIL")
    sys.exit(1)
except wav.FloorReject as e:
    assert str(e) == "state_path_unavailable"
    print("P01 path unavailable rejected: PASS")

# write failure (no floor change)
before = wav.load_local_floor(floor_path)
r_next = make_receipt(seq=2, rid="req-2", nonce="n2", prev=canonical_digest(r_commit))
try:
    wav.reconcile_local_floor(floor_path, r_next, expected_for(r_next), injected_failure="write_failure")
    print("P02 atomic write failure: FAIL")
    sys.exit(1)
except wav.FloorReject as e:
    assert str(e) == "atomic_write_failed"
after = wav.load_local_floor(floor_path)
assert before == after
print("P02 atomic write failure, floor unchanged: PASS")

# after commit before ack -> durable, retry reconciles
try:
    wav.reconcile_local_floor(floor_path, r_next, expected_for(r_next), injected_failure="after_commit_before_ack")
    print("P03 expected ack failure not raised")
    sys.exit(1)
except wav.FloorReject as e:
    assert str(e) == "durable_commit_ack_lost"
durable = wav.load_local_floor(floor_path)
assert durable["witnessSequence"] == 2
retry_floor = wav.reconcile_local_floor(floor_path, r_next, expected_for(r_next))
assert retry_floor["witnessSequence"] == 2
print("P03 after-commit-before-ack durable + safe retry: PASS")

# corrupt floor -> fail closed and quarantine, no reset
open(floor_path, "wb").write(b"{not json")
try:
    wav.load_local_floor(floor_path)
    print("P04 corrupt floor accepted: FAIL")
    sys.exit(1)
except wav.FloorReject as e:
    assert str(e) == "floor_corrupt"
wav.quarantine_floor(floor_path)
qfloor = json.loads(open(floor_path, "rb").read())
assert qfloor.get("quarantined") is True
assert qfloor.get("corruptRawSha256") == wav.sha256(b"{not json")
try:
    wav.reconcile_local_floor(floor_path, make_receipt(seq=3, rid="req-3", nonce="n3", prev="x"),
                              expected_for(make_receipt(seq=3, rid="req-3", nonce="n3", prev="x")))
    print("P04 reconcile on quarantined floor accepted: FAIL")
    sys.exit(1)
except wav.FloorReject as e:
    assert str(e) == "floor_quarantined"
print("P04 corrupt floor fail-closed + quarantined with evidence, no reset-to-zero: PASS")

print("ALL CP5-C TESTS PASSED")
