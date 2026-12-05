import os, tempfile, sys, subprocess, time, json, ssl, urllib.request, uuid, hashlib
sys.path.insert(0, "/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import datetime

def gen_cert(ca_key, ca_cert, cn, is_server):
    key = ec.generate_private_key(ec.SECP384R1())
    eku = [x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH])] if is_server else [x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH])]
    san = x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]) if is_server else x509.SubjectAlternativeName([x509.RFC822Name("client@test")])
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(eku[0], critical=False)
        .add_extension(san, critical=False)
        .sign(ca_key, hashes.SHA384()))
    return key, cert

d = tempfile.mkdtemp()
ca_key = ec.generate_private_key(ec.SECP384R1())
ca_cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")]))
    .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")]))
    .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"ca.crt"),"wb").write(ca_cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"ca.key"),"wb").write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

sk, sc = gen_cert(ca_key, ca_cert, "srv", True)
open(os.path.join(d,"srv.crt"),"wb").write(sc.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"srv.key"),"wb").write(sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

ck, cc = gen_cert(ca_key, ca_cert, "cli", False)
open(os.path.join(d,"cli.crt"),"wb").write(cc.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"cli.key"),"wb").write(ck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

sign_key = ec.generate_private_key(ec.SECP384R1())
sn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"signer")])
scert = (x509.CertificateBuilder().subject_name(sn).issuer_name(sn).public_key(sign_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(sign_key, hashes.SHA384()))
open(os.path.join(d,"sign.key"),"wb").write(sign_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(os.path.join(d,"sign.crt"),"wb").write(scert.public_bytes(serialization.Encoding.PEM))
crl = (x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)
    .last_update(datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(minutes=1))
    .next_update(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=1))
    .add_extension(x509.CRLNumber(1), critical=False)
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"ca.crl"), "wb").write(crl.public_bytes(serialization.Encoding.PEM))
root_fp = "sha256:" + hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
cli_fp = hashlib.sha256(cc.public_bytes(serialization.Encoding.DER)).hexdigest()
open(os.path.join(d,"roles.json"),"w").write(json.dumps({cli_fp:{"role":"release-verifier","profile_scope":["prof1"],"status":"active"}}))

# db
db = os.path.join(d, "state.db")
import sqlite3
conn = sqlite3.connect(db)
conn.executescript(open("/opt/FIM/witness/db/schema.sql").read())
conn.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
    ("prof1",0,0,0,0,root_fp,"d0",1,datetime.datetime.now(datetime.timezone.utc).isoformat()))
conn.commit(); conn.close()

# start server
proc = subprocess.Popen([sys.executable, "service/main.py", "--db", db, "--cert", os.path.join(d,"srv.crt"), "--key", os.path.join(d,"srv.key"), "--ca", os.path.join(d,"ca.crt"), "--signing-key", os.path.join(d,"sign.key"), "--signing-cert", os.path.join(d,"sign.crt"),
 "--roles", os.path.join(d,"roles.json"), "--root-fingerprint", root_fp, "--crl", os.path.join(d,"ca.crl")], cwd="/opt/FIM/witness", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
time.sleep(2)

# client advance
ctx = ssl.create_default_context(cafile=os.path.join(d,"ca.crt"))
ctx.load_cert_chain(os.path.join(d,"cli.crt"), os.path.join(d,"cli.key"))
ctx.check_hostname = True
req_body = {"request_id": str(uuid.uuid4()), "nonce": os.urandom(16).hex(), "expected_generation":0, "expected_state_digest":"d0", "release_manifest_digest":"rm", "source_manifest_digest":"sm", "oci_manifest_digest":"om", "trust_epoch":0}
data = json.dumps(req_body).encode()
req = urllib.request.Request("https://127.0.0.1:8443/advance/prof1", data=data, headers={"Content-Type":"application/json"})
try:
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        res = json.loads(r.read())
    print("advance:", res["status"], res["receipt_digest"][:12])
    assert res["status"]=="committed"
    print("E2E PASS")
except Exception as e:
    print("E2E FAIL:", e)
    sys.exit(1)
finally:
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()
    print('SRV STDOUT:', proc.stdout.read().decode())
    print('SRV STDERR:', proc.stderr.read().decode())
