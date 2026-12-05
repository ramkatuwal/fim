import atexit
import datetime as dt
import hashlib
import http.server
import importlib.util
import ipaddress
import json
import os
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import threading
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, "/opt/FIM/witness")
D = tempfile.mkdtemp(prefix="r09-tls-crl-")
VERIFIER = "/opt/FIM/scripts/release/witness-aware-verifier.py"
MAIN = "/opt/FIM/witness/service/main.py"
verifier_spec = importlib.util.spec_from_file_location("witness_verifier_r10", VERIFIER)
verifier_module = importlib.util.module_from_spec(verifier_spec)
verifier_spec.loader.exec_module(verifier_module)
PROCS = []
results = []


def report(label, ok, detail=""):
    print(("PASS" if ok else "FAIL"), label, detail)
    results.append(bool(ok))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def cert_fingerprint(cert):
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def save_cert_key(name, cert, key):
    cert_path = os.path.join(D, name + ".crt")
    key_path = os.path.join(D, name + ".key")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cert_path, key_path


def make_ca(name):
    key = ec.generate_private_key(ec.SECP384R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
            .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(key, hashes.SHA384()))
    path = os.path.join(D, name + ".ca.crt")
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert, path


def make_leaf(cn, ca_key, ca_cert, eku, server=False):
    key = ec.generate_private_key(ec.SECP384R1())
    builder = (x509.CertificateBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
               .issuer_name(ca_cert.subject).public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
               .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
               .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
    if server:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
    cert = builder.sign(ca_key, hashes.SHA384())
    return save_cert_key(cn.replace("-", "_"), cert, key), cert


def make_crl(path, issuer, signer_key, revoked=(), last=None, next_update=None):
    now = dt.datetime.now(dt.timezone.utc)
    last = last or now - dt.timedelta(minutes=1)
    next_update = next_update or now + dt.timedelta(days=1)
    builder = (x509.CertificateRevocationListBuilder().issuer_name(issuer)
               .last_update(last).next_update(next_update)
               .add_extension(x509.CRLNumber(1), critical=False))
    for serial in revoked:
        revoked_cert = (x509.RevokedCertificateBuilder().serial_number(serial)
                        .revocation_date(now - dt.timedelta(minutes=1)).build())
        builder = builder.add_revoked_certificate(revoked_cert)
    crl = builder.sign(signer_key, hashes.SHA384())
    with open(path, "wb") as f:
        f.write(crl.public_bytes(serialization.Encoding.PEM))
    return path


ca_key, ca_cert, CA_CRT = make_ca("r09-ca")
ROOT_FP = "sha256:" + cert_fingerprint(ca_cert)
(SRV_CRT, SRV_KEY), server_cert = make_leaf("r09-server-valid", ca_key, ca_cert,
                                              x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, server=True)
(REVOKED_SRV_CRT, REVOKED_SRV_KEY), revoked_server_cert = make_leaf(
    "r09-server-revoked", ca_key, ca_cert, x509.oid.ExtendedKeyUsageOID.SERVER_AUTH, server=True)
(CLI_CRT, CLI_KEY), client_cert = make_leaf("r09-client", ca_key, ca_cert,
                                             x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
(SIGN_CRT, SIGN_KEY), signer_cert = make_leaf("r09-signer", ca_key, ca_cert,
                                               x509.oid.ExtendedKeyUsageOID.CODE_SIGNING)
CLIENT_FP = cert_fingerprint(client_cert)
ROLES = os.path.join(D, "roles.json")
with open(ROLES, "w") as f:
    json.dump({CLIENT_FP: {"role": "release-verifier", "profile_scope": ["profile-r09"],
                           "status": "active"}}, f)

CRL_VALID = make_crl(os.path.join(D, "valid.crl"), ca_cert.subject, ca_key)
CRL_REVOKED_SERVER = make_crl(os.path.join(D, "revoked-server.crl"), ca_cert.subject, ca_key,
                              revoked=(revoked_server_cert.serial_number,))
CRL_EXPIRED = make_crl(os.path.join(D, "expired.crl"), ca_cert.subject, ca_key,
                       last=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=3),
                       next_update=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2))
rogue_key, rogue_ca, ROGUE_CA_CRT = make_ca("r09-rogue-ca")
CRL_FORGED = make_crl(os.path.join(D, "forged.crl"), ca_cert.subject, rogue_key)
_, wrong_ca, WRONG_CA_CRT = make_ca("r09-wrong-tls-ca")

db = os.path.join(D, "state.db")
conn = sqlite3.connect(db)
conn.executescript(open("/opt/FIM/witness/db/schema.sql").read())
conn.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
             ("profile-r09", 1, 0, 0, 0, ROOT_FP, "state-0", 3, dt.datetime.now(dt.timezone.utc).isoformat()))
conn.commit()
conn.close()

offline_stub = os.path.join(D, "offline.py")
with open(offline_stub, "w") as f:
    f.write("import sys\nsys.exit(0)\n")
FLOOR = os.path.join(D, "verifier-floor.json")
os.chmod(D, 0o700)


def start_server(port, cert_path=SRV_CRT, key_path=SRV_KEY, crl_path=CRL_VALID):
    err_path = os.path.join(D, "server-%d.err" % port)
    p = subprocess.Popen([sys.executable, MAIN, "--db", db,
        "--cert", cert_path, "--key", key_path, "--ca", CA_CRT,
        "--signing-key", SIGN_KEY, "--signing-cert", SIGN_CRT,
        "--witness-identity", "witness-r09-ñ", "--root-fingerprint", ROOT_FP,
        "--roles", ROLES, "--crl", crl_path, "--host", "127.0.0.1", "--port", str(port)],
        cwd="/opt/FIM/witness", stdout=subprocess.DEVNULL, stderr=open(err_path, "a"),
        env={**os.environ, "PYTHONPATH": "/opt/FIM/witness"})
    PROCS.append(p)
    return p


def test_client_context():
    ctx = ssl.create_default_context(cafile=CA_CRT)
    ctx.load_cert_chain(CLI_CRT, CLI_KEY)
    return ctx


def wait_ready(port, attempts=80):
    ctx = test_client_context()
    for _ in range(attempts):
        try:
            with urllib.request.urlopen("https://127.0.0.1:%d/health" % port, context=ctx, timeout=1) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.1)
    return False


def checkpoint(port):
    with urllib.request.urlopen("https://127.0.0.1:%d/checkpoint/profile-r09" % port,
                                context=test_client_context(), timeout=5) as r:
        return json.loads(r.read())


def make_auth(port=None, sequence=None):
    if port is not None:
        cp = checkpoint(port)
    else:
        c = sqlite3.connect(db)
        c.row_factory = sqlite3.Row
        cp = dict(c.execute("SELECT * FROM installation_state WHERE installation_profile_id='profile-r09'").fetchone())
        c.close()
    cfg = {
        "schema": "fibermap.witness-authorization.v1",
        "installationProfileId": "profile-r09",
        "witnessIdentity": "witness-r09-ñ",
        "protocolVersion": "fibermap-witness.v1",
        "releaseManifestSha256": "release-r09",
        "sourceManifestSha256": "source-r09",
        "ociManifestSha256": "oci-r09",
        "ociConfigSha256": "oci-config-r09",
        "releaseSequence": sequence or cp["highest_accepted_release_sequence"] + 1,
        "minimumReleaseSequence": cp["minimum_release_sequence"],
        "trustEpoch": cp["trust_epoch"],
        "stateDigest": cp["current_state_digest"],
        "witnessGeneration": cp["witness_generation"],
        "witnessRootFingerprint": ROOT_FP,
    }
    path = os.path.join(D, "authorization-%s.json" % cfg["releaseSequence"])
    with open(path, "w") as f:
        json.dump(cfg, f, sort_keys=True)
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    return ["--authorized-config", path, "--authorized-config-digest", digest]


def verifier_args(port, auth, crl_path=CRL_VALID, ca_path=CA_CRT, url_override=None):
    witness_url = url_override or ("https://127.0.0.1:%d" % port)
    return [sys.executable, VERIFIER, "--witness-url", witness_url,
            "--witness-cert", CLI_CRT, "--witness-key", CLI_KEY,
            "--witness-ca", ca_path, "--profile", "profile-r09",
            "--release-manifest", "release-r09", "--source-manifest", "source-r09",
            "--oci-manifest", "oci-r09", "--offline-verifier", offline_stub,
            "--witness-root-cert", CA_CRT, "--witness-signer-cert", SIGN_CRT,
            "--witness-root-fp", ROOT_FP, "--witness-crl", crl_path,
            "--floor-path", FLOOR] + auth


def run_verifier(port, auth, crl_path=CRL_VALID, ca_path=CA_CRT, omit_crl=False, url_override=None):
    cmd = verifier_args(port, auth, crl_path=crl_path, ca_path=ca_path, url_override=url_override)
    if omit_crl:
        i = cmd.index("--witness-crl")
        del cmd[i:i + 2]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def db_state():
    c = sqlite3.connect(db)
    c.row_factory = sqlite3.Row
    row = dict(c.execute("SELECT witness_generation,highest_accepted_release_sequence,current_state_digest FROM installation_state WHERE installation_profile_id='profile-r09'").fetchone())
    receipts = c.execute("SELECT count(*) FROM receipt_ledger WHERE profile_id='profile-r09'").fetchone()[0]
    c.close()
    return row, receipts


try:
    port = free_port()
    proc = start_server(port)
    report("R09 healthy witness process is reachable", wait_ready(port))

    for sequence in (1, 2, 3):
        auth = make_auth(port)
        result = run_verifier(port, auth)
        report("R09 valid non-revoked TLS admission %d" % sequence,
               result.returncode == 0 and "verified" in result.stdout,
               (result.stdout or result.stderr).strip()[-120:])
    floor_after_three = open(FLOOR, "rb").read()
    state_after_three, receipts_after_three = db_state()
    report("R09 Unicode three-admission verifier flow preserved",
           state_after_three["witness_generation"] == 3 and receipts_after_three == 3
           and json.loads(floor_after_three)["witnessReceipt"]["witnessIdentity"] == "witness-r09-ñ",
           "gen=%d receipts=%d" % (state_after_three["witness_generation"], receipts_after_three))

    auth = make_auth(port)
    valid_https = "https://127.0.0.1:%d" % port
    report("R10 valid HTTPS origin accepted",
           verifier_module.normalize_witness_url(valid_https) == valid_https, valid_https)
    url_rejected = []
    for invalid in ("http://127.0.0.1:1", "https://user:pass@127.0.0.1:443",
                    "https://127.0.0.1:443/base", "https://127.0.0.1:443/?x=1",
                    "https://127.0.0.1:443/#fragment"):
        try:
            verifier_module.normalize_witness_url(invalid)
            url_rejected.append(False)
        except ValueError:
            url_rejected.append(True)
    report("R10 URL credentials/components/schemes rejected", all(url_rejected))

    # The CLI rejects HTTP before trying to reach the intentionally unused port.
    http_result = run_verifier(port, auth, url_override="http://127.0.0.1:1")
    report("R10 HTTP witness URL rejected before network", http_result.returncode == 15
           and "must use HTTPS" in http_result.stdout,
           (http_result.stdout or http_result.stderr).strip()[-100:])

    http_target_hits = []
    class HttpTargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            http_target_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args):
            pass

    plain_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), HttpTargetHandler)
    plain_thread = threading.Thread(target=plain_server.serve_forever, daemon=True)
    plain_thread.start()
    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/redirect-target" % plain_server.server_address[1])
            self.send_header("Content-Length", "0")
            self.end_headers()
        def log_message(self, *args):
            pass

    redirect_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    redirect_context.minimum_version = ssl.TLSVersion.TLSv1_3
    redirect_context.load_cert_chain(SRV_CRT, SRV_KEY)
    redirect_server.socket = redirect_context.wrap_socket(redirect_server.socket, server_side=True)
    redirect_thread = threading.Thread(target=redirect_server.serve_forever, daemon=True)
    redirect_thread.start()
    floor_before_redirect = open(FLOOR, "rb").read()
    state_before_redirect, receipts_before_redirect = db_state()
    redirect_result = run_verifier(port, auth,
        url_override="https://127.0.0.1:%d" % redirect_server.server_address[1])
    floor_after_redirect = open(FLOOR, "rb").read()
    state_after_redirect, receipts_after_redirect = db_state()
    report("R10 HTTPS-to-HTTP redirect rejected without following",
           redirect_result.returncode == 15 and "witness redirect rejected" in redirect_result.stdout
           and not http_target_hits,
           (redirect_result.stdout or redirect_result.stderr).strip()[-120:])
    report("R10 redirect rejection creates no admission/floor movement",
           floor_after_redirect == floor_before_redirect
           and state_after_redirect == state_before_redirect
           and receipts_after_redirect == receipts_before_redirect,
           "http_hits=%d" % len(http_target_hits))
    redirect_server.shutdown(); redirect_server.server_close(); redirect_thread.join(timeout=2)
    plain_server.shutdown(); plain_server.server_close(); plain_thread.join(timeout=2)

    # Configuration failures are rejected before any witness TLS request.
    missing_arg = run_verifier(port, auth, omit_crl=True)
    report("R09 missing CRL argument fails closed", missing_arg.returncode == 2 and "--witness-crl" in missing_arg.stderr,
           missing_arg.stderr.strip()[-100:])
    missing_path = os.path.join(D, "missing.crl")
    missing_file = run_verifier(port, auth, crl_path=missing_path)
    report("R09 missing CRL file fails closed", missing_file.returncode == 10 and "CRL" in missing_file.stdout,
           missing_file.stdout.strip()[-100:])
    expired = run_verifier(port, auth, crl_path=CRL_EXPIRED)
    report("R09 expired CRL fails closed", expired.returncode == 10 and "CRL expired" in expired.stdout,
           expired.stdout.strip()[-100:])
    forged = run_verifier(port, auth, crl_path=CRL_FORGED)
    report("R09 invalidly signed CRL fails closed", forged.returncode == 10 and "CRL signature invalid" in forged.stdout,
           forged.stdout.strip()[-100:])

    wrong_ca = run_verifier(port, auth, ca_path=WRONG_CA_CRT)
    report("R09 wrong TLS CA rejected on actual HTTPS request",
           wrong_ca.returncode == 14 and "verification failed on actual HTTPS connection" in wrong_ca.stdout,
           wrong_ca.stdout.strip()[-140:])

    for p in PROCS:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=5)
    PROCS.clear()

    revoked_port = free_port()
    revoked_proc = start_server(revoked_port, cert_path=REVOKED_SRV_CRT,
                                key_path=REVOKED_SRV_KEY, crl_path=CRL_REVOKED_SERVER)
    report("R09 revoked-certificate server process is reachable without CRL checking",
           wait_ready(revoked_port))
    revoked_auth = make_auth(sequence=4)
    floor_before_revoked = open(FLOOR, "rb").read()
    state_before_revoked, receipts_before_revoked = db_state()
    revoked_result = run_verifier(revoked_port, revoked_auth, crl_path=CRL_REVOKED_SERVER)
    report("R09 actual TLS connection rejects revoked witness server certificate",
           revoked_result.returncode == 13 and "certificate revoked on actual HTTPS connection" in revoked_result.stdout,
           revoked_result.stdout.strip()[-160:])
    floor_after_revoked = open(FLOOR, "rb").read()
    state_after_revoked, receipts_after_revoked = db_state()
    report("R09 revocation failure produced no admission/floor advancement",
           floor_after_revoked == floor_before_revoked
           and state_after_revoked == state_before_revoked
           and receipts_after_revoked == receipts_before_revoked,
           "floor_unchanged=%s state=%s receipts=%s" %
           (floor_after_revoked == floor_before_revoked, state_after_revoked, receipts_after_revoked))
finally:
    for p in PROCS:
        try:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=3)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    shutil.rmtree(D, ignore_errors=True)

print("R09 TLS REVOCATION BINDING TESTS:", "PASS" if all(results) else "FAIL")
sys.exit(0 if all(results) else 1)
