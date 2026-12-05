import os, tempfile, sys, json, sqlite3, datetime, hashlib
sys.path.insert(0, "/opt/FIM/witness")
from db.database import connect, init_schema
from service.handler import Handler
from auth.signer import EcdsaSigner

def make_handler(d):
    db = os.path.join(d, "s.db")
    c = connect(db); init_schema(c)
    c.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("p",0,0,0,0,"rf","d0",1,datetime.datetime.now(datetime.timezone.utc).isoformat()))
    c.commit(); c.close()
    sk_path = os.path.join(d, "sk.pem")
    sc_path = os.path.join(d, "sc.pem")
    from cryptography.hazmat.primitives import serialization, hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP384R1())
    open(sk_path,"wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test-signer")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA384()))
    open(sc_path,"wb").write(cert.public_bytes(serialization.Encoding.PEM))
    signer = EcdsaSigner(sk_path, cert_path=sc_path)
    return Handler(db, signer, "rf"), db

def test_idempotent_replay():
    d = tempfile.mkdtemp()
    h, db = make_handler(d)
    req = {"request_id":"r1","nonce":"n1","expected_generation":0,"expected_state_digest":"d0","release_manifest_digest":"rm","source_manifest_digest":"sm","oci_manifest_digest":"om","trust_epoch":0}
    r1 = h.advance("p", req, "actor", "state-operator")
    assert r1["status"]=="committed"
    # replay same request -> committed receipt returned
    r2 = h.advance("p", req, "actor", "state-operator")
    assert r2["status"]=="committed"
    assert r2["receipt_digest"]==r1["receipt_digest"]
    print("idempotent replay OK")

def test_nonce_reuse_conflict():
    d = tempfile.mkdtemp()
    h, db = make_handler(d)
    req1 = {"request_id":"r1","nonce":"n1","expected_generation":0,"expected_state_digest":"d0","release_manifest_digest":"rm","source_manifest_digest":"sm","oci_manifest_digest":"om","trust_epoch":0}
    h.advance("p", req1, "actor", "state-operator")
    req2 = {"request_id":"r2","nonce":"n1","expected_generation":1,"expected_state_digest":None,"release_manifest_digest":"rm2","source_manifest_digest":"sm2","oci_manifest_digest":"om2","trust_epoch":0}
    # update digest by reading
    import sqlite3
    c = sqlite3.connect(db); c.row_factory=sqlite3.Row
    row = c.execute("SELECT current_state_digest FROM installation_state WHERE installation_profile_id='p'").fetchone()
    req2["expected_state_digest"]=row["current_state_digest"]
    req2["expected_generation"]=1
    try:
        h.advance("p", req2, "actor", "state-operator")
        print("FAIL: nonce reuse accepted")
        sys.exit(1)
    except Exception as e:
        assert "nonce_reuse" in str(getattr(e,"code",e))
        print("nonce reuse rejected OK")

def test_stale_generation():
    d = tempfile.mkdtemp()
    h, db = make_handler(d)
    req = {"request_id":"r1","nonce":"n1","expected_generation":5,"expected_state_digest":"d0","release_manifest_digest":"rm","source_manifest_digest":"sm","oci_manifest_digest":"om","trust_epoch":0}
    try:
        h.advance("p", req, "actor", "state-operator")
        print("FAIL: stale gen accepted")
        sys.exit(1)
    except Exception as e:
        assert "stale_generation" in str(getattr(e,"code",e))
        print("stale generation rejected OK")

def test_legacy_committed_request_retry():
    d = tempfile.mkdtemp()
    h, db = make_handler(d)
    req = {"request_id":"legacy-r1","nonce":"legacy-n1","expected_generation":0,
           "expected_state_digest":"d0","release_manifest_digest":"rm",
           "source_manifest_digest":"sm","oci_manifest_digest":"om","trust_epoch":0,
           "legacy_float_extension":1.0}
    first = h.advance("p", req, "actor", "state-operator")
    legacy_digest = hashlib.sha256(json.dumps(req, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()
    c = sqlite3.connect(db)
    c.execute("UPDATE request_ledger SET canonical_payload_digest=? WHERE request_id=?", (legacy_digest, "legacy-r1"))
    c.commit(); c.close()
    retry = h.advance("p", req, "actor", "state-operator")
    assert retry["receipt_digest"] == first["receipt_digest"]
    print("legacy committed request retry preserved without state transition OK")

if __name__ == "__main__":
    test_idempotent_replay()
    test_nonce_reuse_conflict()
    test_stale_generation()
    test_legacy_committed_request_retry()
    print("CRASH/CONSISTENCY TESTS PASSED")
