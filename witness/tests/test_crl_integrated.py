import atexit, os, sys, tempfile, datetime as dt, subprocess, time, ssl, urllib.request, urllib.error, sqlite3, json, hashlib
sys.path.insert(0, "/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import ipaddress

d = tempfile.mkdtemp()
PORT = 8444

def write(name, obj, key=None):
    p = os.path.join(d, name)
    open(p, "wb").write(obj.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        open(os.path.join(d, name.replace(".crt", ".key")), "wb").write(
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return p

ca_key = ec.generate_private_key(ec.SECP384R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "crl-test-ca")])
ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
      .serial_number(x509.random_serial_number())
      .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
      .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
          content_commitment=False, key_encipherment=False, data_encipherment=False,
          key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
      .sign(ca_key, hashes.SHA384()))
write("ca.crt", ca)
root_fp = "sha256:" + hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()

def leaf(cn, serial, eku, san=False):
    k = ec.generate_private_key(ec.SECP384R1())
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca.subject).public_key(k.public_key()).serial_number(serial)
         .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    c = b.sign(ca_key, hashes.SHA384())
    return k, write(cn + ".crt", c, k)

srv_key, srv_crt = leaf("localhost", 1001, x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, san=True)
good_key, good_crt = leaf("authorized-client", 1002, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
bad_key, bad_crt = leaf("revoked-client", 2001, x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
sign_key, sign_crt = leaf("signer", 1003, x509.oid.ExtendedKeyUsageOID.CODE_SIGNING)

crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
       .next_update(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
       .add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(2001)
           .revocation_date(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).build(ca_key))
       .sign(ca_key, hashes.SHA384()))
crl_path = os.path.join(d, "client.crl")
open(crl_path, "wb").write(crl.public_bytes(serialization.Encoding.PEM))

good_fp = hashlib.sha256(x509.load_pem_x509_certificate(open(good_crt,"rb").read()).public_bytes(serialization.Encoding.DER)).hexdigest()
roles = os.path.join(d, "roles.json")
open(roles, "w").write(json.dumps({good_fp: {"role": "release-verifier", "profile_scope": ["prof1"], "status": "active"}}))

db = os.path.join(d, "state.db")
conn = sqlite3.connect(db)
conn.executescript(open("/opt/FIM/witness/db/schema.sql").read())
conn.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
    ("prof1", 1, 0, 0, 0, root_fp, "d0", 1, dt.datetime.now(dt.timezone.utc).isoformat()))
conn.commit(); conn.close()

errlog = os.path.join(d, "server.err")
proc = subprocess.Popen([sys.executable, "service/main.py", "--db", db,
    "--cert", srv_crt, "--key", os.path.join(d, "localhost.key"), "--ca", os.path.join(d, "ca.crt"),
    "--signing-key", os.path.join(d, "signer.key"), "--signing-cert", sign_crt,
    "--root-fingerprint", root_fp, "--roles", roles, "--crl", crl_path,
    "--host", "127.0.0.1", "--port", str(PORT)],
    cwd="/opt/FIM/witness", stdout=subprocess.PIPE, stderr=open(errlog, "a"),
    env={**os.environ, "PYTHONPATH": "/opt/FIM/witness"})
time.sleep(2)

def cleanup():
    try:
        proc.terminate(); proc.wait(timeout=5)
    except Exception:
        try: proc.kill()
        except Exception: pass
atexit.register(cleanup)

def ctx_for(cert, key):
    c = ssl.create_default_context(cafile=os.path.join(d, "ca.crt"))
    c.load_cert_chain(cert, key)
    c.minimum_version = ssl.TLSVersion.TLSv1_3
    return c

def post(cert, key, req):
    rq = urllib.request.Request("https://localhost:%d/advance/prof1" % PORT,
        data=json.dumps(req).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(rq, context=ctx_for(cert, key), timeout=8) as r:
        return r.status, json.loads(r.read())

def req(rid, nonce):
    return {"request_id": rid, "nonce": nonce, "expected_generation": 0, "expected_state_digest": "d0",
            "release_manifest_digest": "rm", "source_manifest_digest": "sm", "oci_manifest_digest": "om",
            "trust_epoch": 1}

# 1) Authorized client must succeed (proves server is functioning and reachable)
status, body = post(good_crt, os.path.join(d, "authorized-client.key"), req("good-1", "nonce-good-1"))
assert status == 200 and body.get("status") == "committed"
print("C01 authorized non-revoked client succeeded:", status, body["receipt_digest"][:16])

# 2) Revoked client must fail at TLS with a revocation-specific error
rev_error = None
try:
    post(bad_crt, os.path.join(d, "revoked-client.key"), req("bad-1", "nonce-bad-1"))
except Exception as e:
    rev_error = "%s: %s" % (type(e).__name__, str(e))
print("C02 revoked client error:", rev_error)
assert rev_error is not None and "certificate revoked" in rev_error.lower(), "failure was not revocation-specific"

# 3) Server still healthy for authorized client; no state advance/receipt from rejected request
rq = urllib.request.Request("https://localhost:%d/health" % PORT)
with urllib.request.urlopen(rq, context=ctx_for(good_crt, os.path.join(d, "authorized-client.key")), timeout=8) as r:
    health = json.loads(r.read())
assert r.status == 200 and health.get("status") == "ok"
print("C03 authorized client still healthy after rejection:", health)
conn = sqlite3.connect(db)
ledger = conn.execute("SELECT request_id,state FROM request_ledger ORDER BY request_id").fetchall()
receipts = conn.execute("SELECT request_id FROM receipt_ledger ORDER BY request_id").fetchall()
gen = conn.execute("SELECT witness_generation FROM installation_state").fetchone()[0]
conn.close()
print("C03 ledger:", ledger, "receipts:", receipts, "generation:", gen)
assert all(r[0] != "bad-1" for r in ledger)
assert all(r[0] != "bad-1" for r in receipts)
assert gen == 1
print("CRL INTEGRATED TEST PASS (server-enforced client revocation, no state change from rejected request)")
cleanup()
