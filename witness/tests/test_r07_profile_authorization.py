import atexit, datetime as dt, hashlib, ipaddress, json, os, sqlite3, ssl, subprocess, sys, tempfile, time, uuid, urllib.error, urllib.request
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

D = tempfile.mkdtemp(prefix="r07-")
print("R07_WORKDIR", D, flush=True)
PROCS = []
results = []


def report(label, ok, detail=""):
    print(("PASS" if ok else "FAIL"), label, detail)
    results.append(bool(ok))


def fp_der(cert):
    return "sha256:" + hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def write_cert(name, cert, key=None):
    cp = os.path.join(D, name + ".crt")
    open(cp, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
    if key is not None:
        kp = os.path.join(D, name + ".key")
        open(kp, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return cp, kp
    return cp, None


def leaf(cn, eku, san=False):
    k = ec.generate_private_key(ec.SECP384R1())
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    c = b.sign(ca_key, hashes.SHA384())
    return write_cert(cn.replace("-", "_"), c, k)


ca_key = ec.generate_private_key(ec.SECP384R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "r07-ca")])
ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
      .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
      .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=2))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
          content_commitment=False, key_encipherment=False, data_encipherment=False,
          key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
      .sign(ca_key, hashes.SHA384()))
CA_CRT, _ = write_cert("ca", ca)
ROOT_FP = fp_der(ca)

SRV_CRT, SRV_KEY = leaf("localhost", x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, san=True)
CLI_A_CRT, CLI_A_KEY = leaf("client-a", x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
CLI_B_CRT, CLI_B_KEY = leaf("client-b", x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
CLI_REV_CRT, CLI_REV_KEY = leaf("client-revoked", x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
CLI_AUD_CRT, CLI_AUD_KEY = leaf("client-audit", x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
CLI_UNKNOWN_CRT, CLI_UNKNOWN_KEY = leaf("client-unknown", x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)

sign_key = ec.generate_private_key(ec.SECP384R1())
sign_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "r07-signer")])
sign_cert = (x509.CertificateBuilder().subject_name(sign_name).issuer_name(sign_name)
             .public_key(sign_key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
             .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .sign(sign_key, hashes.SHA384()))
SIGN_KEY = os.path.join(D, "signer.key")
SIGN_CRT = os.path.join(D, "signer.crt")
open(SIGN_KEY, "wb").write(sign_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
open(SIGN_CRT, "wb").write(sign_cert.public_bytes(serialization.Encoding.PEM))

crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
       .next_update(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
       .add_extension(x509.CRLNumber(1), critical=False)
       .sign(ca_key, hashes.SHA384()))
CRL_PATH = os.path.join(D, "ca.crl")
open(CRL_PATH, "wb").write(crl.public_bytes(serialization.Encoding.PEM))


def cert_fp(path):
    return hashlib.sha256(x509.load_pem_x509_certificate(open(path, "rb").read()).public_bytes(serialization.Encoding.DER)).hexdigest()


FP_A = cert_fp(CLI_A_CRT)
FP_B = cert_fp(CLI_B_CRT)
FP_REV = cert_fp(CLI_REV_CRT)
FP_AUD = cert_fp(CLI_AUD_CRT)

roles = {
    FP_A: {"role": "release-verifier", "profile_scope": ["profile-a"], "status": "active"},
    FP_B: {"role": "release-verifier", "profile_scope": ["profile-b"], "status": "active"},
    FP_REV: {"role": "release-verifier", "profile_scope": ["profile-a", "profile-b"], "status": "revoked"},
    FP_AUD: {"role": "audit-reader", "profile_scope": ["profile-a"], "status": "active"},
}
ROLES_PATH = os.path.join(D, "roles.json")
open(ROLES_PATH, "w").write(json.dumps(roles))

db = os.path.join(D, "state.db")
c = sqlite3.connect(db)
c.executescript(open("/opt/FIM/witness/db/schema.sql").read())
for pid, sd in (("profile-a", "state-a"), ("profile-b", "state-b")):
    c.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
              (pid, 1, 0, 0, 0, ROOT_FP, sd, 3, dt.datetime.now(dt.timezone.utc).isoformat()))
c.commit(); c.close()

PORT = 8471
proc = subprocess.Popen([sys.executable, "/opt/FIM/witness/service/main.py", "--db", db,
    "--cert", SRV_CRT, "--key", SRV_KEY, "--ca", CA_CRT,
    "--signing-key", SIGN_KEY, "--signing-cert", SIGN_CRT,
    "--witness-identity", "r07-witness",
    "--root-fingerprint", ROOT_FP, "--port", str(PORT), "--roles", ROLES_PATH, "--crl", CRL_PATH],
    cwd="/opt/FIM/witness", stdout=subprocess.DEVNULL, stderr=open(os.path.join(D, "server.err"), "a"),
    env={**os.environ, "PYTHONPATH": "/opt/FIM/witness"})
PROCS.append(proc)
atexit.register(lambda: (proc.terminate(), proc.wait(timeout=3)) if proc.poll() is None else None)

ready = False
for _ in range(100):
    try:
        c2 = ssl.create_default_context(cafile=CA_CRT)
        c2.load_cert_chain(CLI_A_CRT, CLI_A_KEY)
        with urllib.request.urlopen("https://127.0.0.1:%d/health" % PORT, context=c2, timeout=1) as r:
            if r.status == 200:
                ready = True
                break
    except Exception:
        time.sleep(0.1)
report("R07 server ready", ready)


def post(cert, key, profile, state=None):
    c2 = ssl.create_default_context(cafile=CA_CRT)
    c2.load_cert_chain(cert, key)
    req = {"request_id": str(uuid.uuid4()), "nonce": os.urandom(16).hex(),
           "expected_generation": 0, "expected_state_digest": state or ("state-a" if profile == "profile-a" else "state-b"),
           "release_manifest_digest": "rm", "source_manifest_digest": "sm",
           "oci_manifest_digest": "om", "trust_epoch": 1}
    rq = urllib.request.Request("https://127.0.0.1:%d/advance/%s" % (PORT, profile),
                                data=json.dumps(req).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, context=c2, timeout=8) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


# T1: authorized cert for profile A advances A
st, body = post(CLI_A_CRT, CLI_A_KEY, "profile-a")
report("R07 T1 authorized cert advances own profile", st == 200 and body.get("status") == "committed", str(body)[:100])

# T2: same cert cannot advance profile B
st, body = post(CLI_A_CRT, CLI_A_KEY, "profile-b")
report("R07 T2 cert scoped to A rejected on B", st == 403 and body.get("error") == "cert_profile_scope", str(body)[:100])

# T3: revoked cert rejected; unknown cert (not in map) rejected
st, body = post(CLI_REV_CRT, CLI_REV_KEY, "profile-a")
st_rev_b, body_rev_b = post(CLI_REV_CRT, CLI_REV_KEY, "profile-b")
report("R07 T3 revoked cert rejected on both profiles",
       st == st_rev_b == 403 and body.get("error") == body_rev_b.get("error") == "cert_not_active",
       "A=%s B=%s" % (body, body_rev_b))
st_a, body_a = post(CLI_UNKNOWN_CRT, CLI_UNKNOWN_KEY, "profile-a")
st_b, body_b = post(CLI_UNKNOWN_CRT, CLI_UNKNOWN_KEY, "profile-b")
report("R07 T3 unknown cert rejected on both profiles",
       st_a == st_b == 403 and body_a.get("error") == body_b.get("error") == "unknown_cert",
       "A=%s B=%s" % (body_a, body_b))
st, body = post(CLI_AUD_CRT, CLI_AUD_KEY, "profile-a")
report("R07 T3 non-advance role rejected", st == 403 and body.get("error") == "forbidden_role", str(body)[:100])

# T4: role without appropriate profile authorization rejected
report("R07 T4 audit-reader cannot advance", st == 403, str(body)[:100])

# T5: existing single-profile positive test still passes (distinct cert/profile advances)
st2, body2 = post(CLI_B_CRT, CLI_B_KEY, "profile-b")
report("R07 T5 distinct authorized cert advances own profile", st2 == 200 and body2.get("status") == "committed", str(body2)[:100])

for p in PROCS:
    try:
        p.terminate(); p.wait(timeout=3)
    except Exception:
        try: p.kill()
        except Exception: pass

print("R07 PROFILE AUTHORIZATION TESTS:", "PASS" if all(results) else "FAIL")
sys.exit(0 if all(results) else 1)
