import os, tempfile, sys, json, hashlib, subprocess, datetime as dt, time, ssl, urllib.request

d = tempfile.mkdtemp()
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def gen_cert(cn, issuer_name, issuer_key, is_ca=False, serial=None):
    key = ec.generate_private_key(ec.SECP384R1())
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(issuer_name)
         .public_key(key.public_key())
         .serial_number(serial or x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True))
    if is_ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
    cert = b.sign(issuer_key, hashes.SHA384())
    return key, cert


ca_key, ca = gen_cert("witness-ca", x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-ca")]),
                      ca_key if False else None, is_ca=True) if False else (None, None)
# CA
ca_key = ec.generate_private_key(ec.SECP384R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-ca")])
ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
      .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
      .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
          content_commitment=False, key_encipherment=False, data_encipherment=False,
          key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
      .sign(ca_key, hashes.SHA384()))
open(os.path.join(d, "ca.crt"), "wb").write(ca.public_bytes(serialization.Encoding.PEM))

srv_key, srv = gen_cert("localhost", ca.subject, ca_key)
srv = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
       .issuer_name(ca.subject).public_key(srv_key.public_key()).serial_number(x509.random_serial_number())
       .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
       .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
       .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
       .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1"))]), critical=False)
       .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
       .sign(ca_key, hashes.SHA384()))
open(os.path.join(d, "srv.crt"), "wb").write(srv.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d, "srv.key"), "wb").write(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

cli_key, cli = gen_cert("client", ca.subject, ca_key)
cli = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "client")]))
       .issuer_name(ca.subject).public_key(cli_key.public_key()).serial_number(x509.random_serial_number())
       .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
       .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
       .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
       .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
       .sign(ca_key, hashes.SHA384()))
open(os.path.join(d, "cli.crt"), "wb").write(cli.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d, "cli.key"), "wb").write(cli_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

sign_key, sign = gen_cert("witness-signer", ca.subject, ca_key)
sign = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-signer")]))
        .issuer_name(ca.subject).public_key(sign_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .sign(ca_key, hashes.SHA384()))
open(os.path.join(d, "sign.crt"), "wb").write(sign.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d, "sign.key"), "wb").write(sign_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

# CRL (disposable simulated CA, fresh)
crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1))
       .next_update(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=1))
       .add_extension(x509.CRLNumber(1), critical=False)
       .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"ca.crl"),"wb").write(crl.public_bytes(serialization.Encoding.PEM))

# DB
db = os.path.join(d, "state.db")
import sqlite3
conn = sqlite3.connect(db)
conn.executescript(open("/opt/FIM/witness/db/schema.sql").read())
conn.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
    ("profile-alpha", 1, 0, 1, 0, "rootfp", "state-0", 1, dt.datetime.now(dt.timezone.utc).isoformat()))
conn.commit(); conn.close()

root_fp = "sha256:" + hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
cli_fp = hashlib.sha256(cli.public_bytes(serialization.Encoding.DER)).hexdigest()
roles_path = os.path.join(d, "roles.json")
open(roles_path, "w").write(json.dumps({cli_fp: {"role": "release-verifier", "profile_scope": ["profile-alpha"], "status": "active"}}))

# stub offline verifier that exits 0
stub = os.path.join(d, "stub_offline.py")
open(stub, "w").write("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")

# artifact placeholder files
for name in ("release-manifest", "source-manifest", "oci-manifest"):
    open(os.path.join(d, name), "w").write(name)

floor = os.path.join(d, "witness-floor.json")

# start witness
proc = subprocess.Popen([sys.executable, "service/main.py", "--db", db,
    "--cert", os.path.join(d, "srv.crt"), "--key", os.path.join(d, "srv.key"),
    "--ca", os.path.join(d, "ca.crt"), "--signing-key", os.path.join(d, "sign.key"),
    "--signing-cert", os.path.join(d, "sign.crt"), "--witness-identity", "witness-node-1",
    "--root-fingerprint", root_fp, "--port", "8443", "--roles", roles_path, "--crl", os.path.join(d, "ca.crl")],
    cwd="/opt/FIM/witness", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    env={**os.environ, "PYTHONPATH": "/opt/FIM/witness"})
time.sleep(2)

VERIFIER = "/opt/FIM/scripts/release/witness-aware-verifier.py"
base_args = [sys.executable, VERIFIER,
    "--witness-url", "https://127.0.0.1:8443",
    "--witness-root-cert", os.path.join(d, "ca.crt"),
    "--witness-signer-cert", os.path.join(d, "sign.crt"),
    "--witness-crl", os.path.join(d, "ca.crl"),
    "--witness-cert", os.path.join(d, "cli.crt"),
    "--witness-key", os.path.join(d, "cli.key"),
    "--witness-ca", os.path.join(d, "ca.crt"),
    "--profile", "profile-alpha",
    "--release-manifest", "release-manifest-sha256",
    "--source-manifest", "source-manifest-sha256",
    "--oci-manifest", "oci-manifest-sha256",
    "--offline-verifier", stub,
    "--witness-root-cert", os.path.join(d, "ca.crt"),
    "--witness-signer-cert", os.path.join(d, "sign.crt"),
    "--witness-root-fp", root_fp,
]

def checkpoint():
    ctx = ssl.create_default_context(cafile=os.path.join(d, "ca.crt"))
    ctx.load_cert_chain(os.path.join(d, "cli.crt"), os.path.join(d, "cli.key"))
    with urllib.request.urlopen("https://127.0.0.1:8443/checkpoint/profile-alpha", context=ctx, timeout=5) as r:
        return json.loads(r.read())

def auth_args():
    cp = checkpoint()
    cfg = {
        "schema": "fibermap.witness-authorization.v1",
        "installationProfileId": "profile-alpha",
        "witnessIdentity": "witness-node-1",
        "protocolVersion": "fibermap-witness.v1",
        "releaseManifestSha256": "release-manifest-sha256",
        "sourceManifestSha256": "source-manifest-sha256",
        "ociManifestSha256": "oci-manifest-sha256",
        "ociConfigSha256": "oci-config-sha256",
        "releaseSequence": cp["highest_accepted_release_sequence"] + 1,
        "minimumReleaseSequence": cp["minimum_release_sequence"],
        "trustEpoch": cp["trust_epoch"],
        "stateDigest": cp["current_state_digest"],
        "witnessGeneration": cp["witness_generation"],
        "witnessRootFingerprint": root_fp,
    }
    path = os.path.join(d, "auth.json")
    open(path, "w").write(json.dumps(cfg, sort_keys=True))
    return ["--authorized-config", path, "--authorized-config-digest", hashlib.sha256(open(path, "rb").read()).hexdigest()]

LAST_AUTH = auth_args()

def run_verifier(extra=None, floor_path=None, auth=None):
    args = list(base_args) + (auth or LAST_AUTH)
    if floor_path is not None:
        args += ["--floor-path", floor_path]
    if extra:
        args += extra
    return subprocess.run(args, capture_output=True, text=True, timeout=30)

def report(label, r, expect_success):
    ok = (r.returncode == 0) == expect_success
    print("%s: %s (rc=%d) %s" % (label, "PASS" if ok else "FAIL", r.returncode,
                                 (r.stderr or r.stdout).strip()[:120]))
    if not ok:
        sys.exit(1)

# note: ssl context in verifier uses cafile=ca.crt but URL is 127.0.0.1; check_hostname default True with
# no SNI name -> uses IP; SAN includes IP so ok.
r = run_verifier(floor_path=floor)
LAST_AUTH = auth_args()
report("I01 valid full chain with floor commit", r, True)

# confirm floor persisted
fl = json.loads(open(floor, "rb").read())
assert fl["witnessSequence"] == 1 and fl["profileId"] == "profile-alpha"
print("I01 floor persisted:", fl["witnessSequence"], fl["releaseSequence"])

# missing floor path must fail closed (argparse rc=2) - no local-only fallback
r_missing = run_verifier(floor_path=None)
report("I02 missing --floor-path fails closed", r_missing, False)
assert "--floor-path" in (r_missing.stderr or "")
print("I02 confirmed: no admission without protected floor persistence")

# unavailable/unwritable floor path
bad_floor = os.path.join(d, "no-such-dir", "floor.json")
r_badpath = run_verifier(floor_path=bad_floor, auth=LAST_AUTH)
report("I03 unavailable floor path fails closed", r_badpath, False)
assert "local floor reconciliation failed" in (r_badpath.stdout or "")

# corrupt existing floor
LAST_AUTH = auth_args()
corrupt_floor = os.path.join(d, "corrupt-floor.json")
open(corrupt_floor, "wb").write(b"{corrupt")
os.chmod(corrupt_floor, 0o600)
r_corrupt = run_verifier(floor_path=corrupt_floor, auth=LAST_AUTH)
report("I04 corrupt floor fails closed", r_corrupt, False)

# witness unavailable
unavail = list(base_args)
unavail = [x if x != "https://127.0.0.1:8443" else "https://127.0.0.1:9999" for x in unavail]
r_unavail = subprocess.run(unavail + LAST_AUTH + ["--floor-path", os.path.join(d, "f2.json")],
                           capture_output=True, text=True, timeout=30)
report("I05 witness unavailable fails closed", r_unavail, False)

# error-response sanitization (no exception details/stack traces leaked)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(os.path.join(d, "ca.crt"))
ctx.load_cert_chain(os.path.join(d, "cli.crt"), os.path.join(d, "cli.key"))
def raw_post(path, data):
    rq = urllib.request.Request("https://127.0.0.1:8443" + path, data=data,
                                headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, context=ctx, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
st, txt = raw_post("/advance/profile-alpha", b"{not-json")
ok = st == 400 and json.loads(txt) == {"error": "invalid_json"}
print("S01 invalid JSON sanitized:", st, txt, "PASS" if ok else "FAIL")
assert ok
generation_before = json.loads(urllib.request.urlopen("https://127.0.0.1:8443/checkpoint/profile-alpha", context=ctx, timeout=5).read())["witness_generation"]
for label, payload in [
    ("duplicate member", b'{"request_id":"a","request_id":"b"}'),
    ("invalid UTF-8", b'{"value":"\xff"}'),
    ("lone surrogate", b'{"value":"\\ud800"}'),
    ("NaN", b'{"value":NaN}'),
    ("overflow number", b'{"value":1e400}'),
    ("integer outside binary64", b'{"value":' + b'9' * 400 + b'}'),
]:
    status, body = raw_post("/advance/profile-alpha", payload)
    valid = status == 400 and json.loads(body) == {"error": "invalid_json"}
    print("S03 I-JSON ingress %s:" % label, status, "PASS" if valid else "FAIL")
    assert valid
generation_after = json.loads(urllib.request.urlopen("https://127.0.0.1:8443/checkpoint/profile-alpha", context=ctx, timeout=5).read())["witness_generation"]
assert generation_before == generation_after
st, txt = raw_post("/advance/profile-alpha", json.dumps({"x": "A" * (1 << 20)}).encode())
ok = st in (400, 413) and "Traceback" not in txt and "/" not in txt
print("S02 oversized request sanitized:", st, txt[:100], "PASS" if ok else "FAIL")
assert ok

proc.terminate()
print("PROCESS INTEGRATION DONE")
