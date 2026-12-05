import atexit, datetime as dt, hashlib, importlib.util, ipaddress, json, os, shutil, socket, sqlite3, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request
sys.path.insert(0, "/opt/FIM/witness")
from protocol.canonical import canonical_bytes, canonical_digest
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

D = tempfile.mkdtemp()
VERIFIER = "/opt/FIM/scripts/release/witness-aware-verifier.py"
MAIN = "/opt/FIM/witness/service/main.py"
PROCS = []

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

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

ca_key = ec.generate_private_key(ec.SECP384R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ir002-ca")])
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

def leaf(cn, eku, san=False):
    k = ec.generate_private_key(ec.SECP384R1())
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(ca.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    c = b.sign(ca_key, hashes.SHA384())
    return write_cert(cn.replace("-", "_"), c, k)

SRV_CRT, SRV_KEY = leaf("localhost", x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, san=True)
CLI_CRT, CLI_KEY = leaf("ir002-client", x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
SIGN_CRT, SIGN_KEY = leaf("ir002-signer", x509.oid.ExtendedKeyUsageOID.CODE_SIGNING)
BAD_KEY = ec.generate_private_key(ec.SECP384R1())
BAD_KEY_PATH = os.path.join(D, "bad-signer.key")
open(BAD_KEY_PATH, "wb").write(BAD_KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1))
       .next_update(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1))
       .add_extension(x509.CRLNumber(1), critical=False)
       .sign(ca_key, hashes.SHA384()))
CRL_PATH = os.path.join(D, "ca.crl")
open(CRL_PATH, "wb").write(crl.public_bytes(serialization.Encoding.PEM))
ROOT_FP = fp_der(ca)
CLI_FP = hashlib.sha256(x509.load_pem_x509_certificate(open(CLI_CRT, "rb").read()).public_bytes(serialization.Encoding.DER)).hexdigest()
ROLES = os.path.join(D, "roles.json")
open(ROLES, "w").write(json.dumps({CLI_FP: {"role": "release-verifier", "profile_scope": ["profile-ir002"], "status": "active"}}))
STUB = os.path.join(D, "stub_offline.py")
open(STUB, "w").write("#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n")
for name in ("release-manifest", "source-manifest", "oci-manifest"):
    open(os.path.join(D, name), "w").write(name)
FLOOR = os.path.join(D, "floor.json")
results = []

def report(label, ok, detail=""):
    print(("PASS" if ok else "FAIL"), label, detail)
    results.append(bool(ok))

def fresh_db():
    p = os.path.join(D, "state-%d.db" % len(results))
    c = sqlite3.connect(p)
    c.executescript(open("/opt/FIM/witness/db/schema.sql").read())
    c.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
              ("profile-ir002", 1, 0, 0, 0, ROOT_FP, "state-0", 3, dt.datetime.now(dt.timezone.utc).isoformat()))
    c.commit(); c.close(); return p

def start_server(db, port, identity="witness-ir002-ñ", key_path=None, extra=None):
    cmd = [sys.executable, MAIN, "--db", db, "--cert", SRV_CRT, "--key", SRV_KEY,
           "--ca", CA_CRT, "--signing-key", key_path or SIGN_KEY, "--signing-cert", SIGN_CRT,
           "--witness-identity", identity, "--root-fingerprint", ROOT_FP,
           "--roles", ROLES, "--crl", CRL_PATH, "--host", "127.0.0.1", "--port", str(port)]
    if extra is not None:
        cmd = [sys.executable, MAIN] + extra
    p = subprocess.Popen(cmd, cwd="/opt/FIM/witness", stdout=subprocess.DEVNULL,
                         stderr=open(os.path.join(D, "server-%d.err" % port), "a"),
                         env={**os.environ, "PYTHONPATH": "/opt/FIM/witness"})
    PROCS.append(p)
    return p

def ready(port):
    ctx = ssl.create_default_context(cafile=CA_CRT)
    ctx.load_cert_chain(CLI_CRT, CLI_KEY)
    for _ in range(80):
        try:
            with urllib.request.urlopen("https://127.0.0.1:%d/health" % port, context=ctx, timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False

def checkpoint(port):
    ctx = ssl.create_default_context(cafile=CA_CRT)
    ctx.load_cert_chain(CLI_CRT, CLI_KEY)
    with urllib.request.urlopen("https://127.0.0.1:%d/checkpoint/profile-ir002" % port, context=ctx, timeout=5) as r:
        return json.loads(r.read())

def auth_args(port, identity="witness-ir002-ñ", overrides=None):
    cp = checkpoint(port)
    cfg = {
        "schema": "fibermap.witness-authorization.v1",
        "installationProfileId": "profile-ir002",
        "witnessIdentity": identity,
        "protocolVersion": "fibermap-witness.v1",
        "releaseManifestSha256": "release-manifest",
        "sourceManifestSha256": "source-manifest",
        "ociManifestSha256": "oci-manifest",
        "ociConfigSha256": "oci-config-approved",
        "releaseSequence": cp["highest_accepted_release_sequence"] + 1,
        "minimumReleaseSequence": cp["minimum_release_sequence"],
        "trustEpoch": cp["trust_epoch"],
        "stateDigest": cp["current_state_digest"],
        "witnessGeneration": cp["witness_generation"],
        "witnessRootFingerprint": ROOT_FP,
    }
    cfg.update(overrides or {})
    path = os.path.join(D, "auth-%d-%s.json" % (len(results), cfg["releaseSequence"]))
    open(path, "w").write(json.dumps(cfg, sort_keys=True))
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    return ["--authorized-config", path, "--authorized-config-digest", digest], cfg

def run_verifier(port, auth, extra=None):
    cmd = [sys.executable, VERIFIER, "--witness-url", "https://127.0.0.1:%d" % port,
           "--witness-root-cert", CA_CRT, "--witness-signer-cert", SIGN_CRT,
           "--witness-crl", CRL_PATH, "--witness-cert", CLI_CRT, "--witness-key", CLI_KEY,
           "--witness-ca", CA_CRT, "--profile", "profile-ir002",
           "--release-manifest", "release-manifest", "--source-manifest", "source-manifest",
           "--oci-manifest", "oci-manifest", "--offline-verifier", STUB,
           "--witness-root-fp", ROOT_FP, "--floor-path", FLOOR]
    cmd += auth
    cmd += extra or []
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)

def cms_sign_verify(body, tag):
    body_path = os.path.join(D, tag + ".json")
    sig_path = os.path.join(D, tag + ".der")
    out_path = os.path.join(D, tag + ".out")
    open(body_path, "wb").write(canonical_bytes(body))
    subprocess.run(["openssl", "cms", "-sign", "-binary", "-nodetach", "-in", body_path,
                    "-signer", SIGN_CRT, "-inkey", SIGN_KEY, "-outform", "DER", "-out", sig_path],
                   check=True, capture_output=True)
    vr = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sig_path,
                         "-content", body_path, "-CAfile", CA_CRT, "-certfile", SIGN_CRT,
                         "-out", out_path, "-purpose", "any"], capture_output=True, text=True)
    return vr.returncode == 0

def validate_with(receipt, floor, expected, continuity=False):
    rp = os.path.join(D, "check-receipt.json")
    fp = os.path.join(D, "check-floor.json")
    ep = os.path.join(D, "check-expected.json")
    open(rp, "w").write(json.dumps(receipt))
    open(fp, "w").write(json.dumps(floor))
    open(ep, "w").write(json.dumps(expected))
    code = ("import importlib.util,json,sys; s=importlib.util.spec_from_file_location('wav','%s'); "
            "wav=importlib.util.module_from_spec(s); s.loader.exec_module(wav); "
            "r=json.load(open(sys.argv[1])); f=json.load(open(sys.argv[2])); e=json.load(open(sys.argv[3])); "
            "wav.validate_replay_and_continuity(r,f) if sys.argv[4]=='continuity' else wav.validate_receipt_bindings(r,e)" % VERIFIER)
    return subprocess.run([sys.executable, "-c", code, rp, fp, ep, "continuity" if continuity else "bindings"],
                          capture_output=True, text=True, timeout=30)

def state_row(db):
    c = sqlite3.connect(db); c.row_factory = sqlite3.Row
    row = dict(c.execute("SELECT witness_generation,highest_accepted_release_sequence,last_receipt_digest,current_state_digest FROM installation_state WHERE installation_profile_id='profile-ir002'").fetchone())
    receipts = c.execute("SELECT witness_sequence,previous_receipt_digest,receipt_digest FROM receipt_ledger ORDER BY witness_sequence").fetchall()
    row["receipts"] = [(r[0], r[1], r[2]) for r in receipts]
    c.close(); return row

try:
    db = fresh_db()
    port = free_port()
    start_server(db, port, identity="witness-ir002-ñ")
    report("server ready", ready(port))

    floors = []
    for seq in (1, 2, 3):
        auth, cfg = auth_args(port)
        r = run_verifier(port, auth)
        report("A0%d initial/next distinct release admission" % seq, r.returncode == 0,
               (r.stdout + r.stderr).strip()[:600])
        fl = json.loads(open(FLOOR).read())
        floors.append(fl)
        row = state_row(db)
        receipt = fl["witnessReceipt"]
        unsigned_receipt = {k: v for k, v in receipt.items() if k != "receiptSha256"}
        unicode_receipt_ok = (receipt["witnessIdentity"] == "witness-ir002-ñ"
                              and receipt["receiptSha256"] == canonical_digest(unsigned_receipt)
                              and fl["witnessReceiptSha256"] == canonical_digest(receipt))
        report("R08 actual verifier CMS/digest accepted Unicode witness identity",
               r.returncode == 0 and unicode_receipt_ok,
               "identity=%s receipt=%s" % (receipt["witnessIdentity"], fl["witnessReceiptSha256"][:16]))
        ok = (fl["witnessSequence"] == seq and fl["releaseSequence"] == seq
              and receipt["previousWitnessReceiptSha256"] == (floors[-2]["witnessReceiptSha256"] if seq > 1 else "")
              and row["receipts"][-1][1] == receipt["previousWitnessReceiptSha256"]
              and row["last_receipt_digest"] == fl["witnessReceiptSha256"]
              and row["witness_generation"] == seq)
        report("R01 authoritative previous digest persisted gen=%d" % seq, ok,
               "prev=%s" % receipt["previousWitnessReceiptSha256"][:12])

    cp = checkpoint(port)
    ctx = ssl.create_default_context(cafile=CA_CRT)
    ctx.load_cert_chain(CLI_CRT, CLI_KEY)
    req = {"request_id": "retry-ir002", "nonce": os.urandom(16).hex(),
           "expected_generation": cp["witness_generation"], "expected_state_digest": cp["current_state_digest"],
           "release_manifest_digest": "release-manifest", "source_manifest_digest": "source-manifest",
           "oci_manifest_digest": "oci-manifest", "oci_config_digest": "oci-config-approved",
            "witness_identity": "witness-ir002-ñ", "protocol_version": "fibermap-witness.v1",
           "trust_epoch": cp["trust_epoch"]}
    def post(path, data):
        rq = urllib.request.Request("https://127.0.0.1:%d%s" % (port, path), data=canonical_bytes(data),
                                    headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(rq, context=ctx, timeout=8) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    before = state_row(db)
    s1, b1 = post("/advance/profile-ir002", req)
    s2, b2 = post("/advance/profile-ir002", req)
    after = state_row(db)
    report("A04 legitimate retry returns original receipt without transition",
           s1 == s2 == 200 and b1["receipt_digest"] == b2["receipt_digest"]
           and after["witness_generation"] == before["witness_generation"] + 1,
           "gen %d->%d" % (before["witness_generation"], after["witness_generation"]))

    floor = json.loads(open(FLOOR).read())
    receipt = floor["witnessReceipt"]
    auth, cfg = auth_args(port)
    signer_fp = "sha256:" + hashlib.sha256(x509.load_pem_x509_certificate(open(SIGN_CRT, "rb").read()).public_bytes(serialization.Encoding.DER)).hexdigest()
    expected = {k: receipt[k] for k in ("requestId", "requestNonce", "requestDigestSha256", "witnessGeneration",
                                        "stateDigest", "trustEpoch", "releaseSequence", "witnessSequence",
                                        "issuedAt", "expiresAt")}
    expected.update({"installationProfileId": "profile-ir002", "witnessIdentity": cfg["witnessIdentity"],
                     "releaseManifestSha256": cfg["releaseManifestSha256"],
                     "sourceManifestSha256": cfg["sourceManifestSha256"],
                     "ociManifestSha256": cfg["ociManifestSha256"],
                     "ociConfigSha256": cfg["ociConfigSha256"],
                     "protocolVersion": cfg["protocolVersion"],
                     "minimumReleaseSequence": cfg["minimumReleaseSequence"],
                     "witnessRootFingerprint": ROOT_FP, "signerCertificateFingerprint": signer_fp})

    bad_prev = dict(receipt)
    bad_prev.update({"requestId": "bad-prev-rid", "requestNonce": os.urandom(16).hex(),
                     "witnessSequence": floor["witnessSequence"] + 1,
                     "witnessGeneration": floor["witnessGeneration"] + 1,
                     "releaseSequence": floor["releaseSequence"] + 1,
                     "previousWitnessReceiptSha256": "wrong-previous-digest"})
    bad_prev["receiptSha256"] = hashlib.sha256(canonical_bytes({k: v for k, v in bad_prev.items() if k != "receiptSha256"})).hexdigest()
    ok_cms = cms_sign_verify(bad_prev, "bad-prev")
    r = validate_with(bad_prev, floor, expected, continuity=True)
    report("A04 previous-receipt mismatch rejected (valid CMS)", ok_cms and r.returncode != 0 and "previous_receipt_mismatch" in (r.stdout + r.stderr),
           (r.stderr or r.stdout).strip()[-80:])

    bad_oci = dict(receipt); bad_oci["ociConfigSha256"] = "oci-config-EXTERNAL-WRONG"; bad_oci["receiptSha256"] = hashlib.sha256(canonical_bytes({k: v for k, v in bad_oci.items() if k != "receiptSha256"})).hexdigest()
    ok_cms = cms_sign_verify(bad_oci, "bad-oci")
    r = validate_with(bad_oci, floor, expected)
    report("A05 wrong externally authorized OCI config identity rejected (valid CMS)", ok_cms and r.returncode != 0 and "ociConfigSha256" in (r.stdout + r.stderr),
           (r.stderr or r.stdout).strip()[-80:])

    bad_id = dict(receipt); bad_id["witnessIdentity"] = "unauthorized-witness"; bad_id["receiptSha256"] = hashlib.sha256(canonical_bytes({k: v for k, v in bad_id.items() if k != "receiptSha256"})).hexdigest()
    ok_cms = cms_sign_verify(bad_id, "bad-id")
    r = validate_with(bad_id, floor, expected)
    report("A06 wrong authorized witness identity rejected (valid CMS)", ok_cms and r.returncode != 0 and "witnessIdentity" in (r.stdout + r.stderr),
           (r.stderr or r.stdout).strip()[-80:])

    missing_cmd = [sys.executable, MAIN, "--db", fresh_db(), "--cert", SRV_CRT, "--key", SRV_KEY,
                   "--ca", CA_CRT, "--signing-key", SIGN_KEY, "--signing-cert", SIGN_CRT,
                   "--root-fingerprint", ROOT_FP, "--roles", ROLES, "--port", str(free_port())]
    r = subprocess.run(missing_cmd, capture_output=True, text=True, timeout=10)
    report("A07 missing mandatory CRL startup rejected", r.returncode != 0 and "--crl" in (r.stderr or ""),
           (r.stderr or "").strip()[-90:])

    wrong_fp_cmd = missing_cmd + ["--crl", CRL_PATH, "--root-fingerprint", "sha256:" + "0" * 64]
    r = subprocess.run(wrong_fp_cmd, capture_output=True, text=True, timeout=10)
    auth, cfg = auth_args(port)
    bad_pin = list(auth) + ["--witness-root-fp", "sha256:" + "0" * 64]
    rv = run_verifier(port, bad_pin)
    report("A08 incorrect trust-root fingerprint rejected", r.returncode == 13 and rv.returncode == 12
           and "root fingerprint" in (r.stderr or "") and "authorization check failed" in (rv.stdout or ""),
           "server=%d verifier=%d" % (r.returncode, rv.returncode))

    bad_db = fresh_db(); bad_port = free_port()
    start_server(bad_db, bad_port, key_path=BAD_KEY_PATH)
    report("A09 CMS-failure server ready", ready(bad_port))
    cp = checkpoint(bad_port)
    bad_req = {"request_id": "cms-fail", "nonce": os.urandom(16).hex(),
               "expected_generation": cp["witness_generation"], "expected_state_digest": cp["current_state_digest"],
               "release_manifest_digest": "release-manifest", "source_manifest_digest": "source-manifest",
               "oci_manifest_digest": "oci-manifest", "trust_epoch": cp["trust_epoch"]}
    st, txt = post("/advance/profile-ir002", bad_req) if bad_port == port else (None, None)
    ctx2 = ssl.create_default_context(cafile=CA_CRT); ctx2.load_cert_chain(CLI_CRT, CLI_KEY)
    rq = urllib.request.Request("https://127.0.0.1:%d/advance/profile-ir002" % bad_port,
                                data=json.dumps(bad_req).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, context=ctx2, timeout=8) as rr:
            st, txt = rr.status, json.loads(rr.read())
    except urllib.error.HTTPError as e:
        st, txt = e.code, json.loads(e.read())
    row = state_row(bad_db)
    report("A09 CMS signing failure prevents committed decision", st == 500 and txt.get("error") == "cms_signing_failed"
           and row["witness_generation"] == 0 and row["receipts"] == [], "%s %s" % (st, txt))

    runner = subprocess.run(["bash", "witness/tests/run-all.sh"], cwd="/opt/FIM", capture_output=True, text=True,
                            env={**os.environ, "WITNESS_TESTS": "test_runner_failure_probe", "WITNESS_INTENTIONAL_FAILURE": "1"})
    report("A10 aggregate test-runner failure propagation", runner.returncode != 0 and "AGGREGATE_EXIT=1" in runner.stdout,
           "rc=%d" % runner.returncode)
finally:
    for p in PROCS:
        try:
            p.terminate(); p.wait(timeout=3)
        except Exception:
            try: p.kill()
            except Exception: pass
    shutil.rmtree(D, ignore_errors=True)

print("INDEPENDENT REVIEW 002 PROCESS TESTS:", "PASS" if all(results) else "FAIL")
sys.exit(0 if all(results) else 1)
