"""Genuine external SIGKILL test (no in-process exit hook): kill service from parent after PREPARED is durable."""
import atexit, os, sys, tempfile, datetime as dt, sqlite3, hashlib, subprocess, time, ssl, urllib.request, json, threading, ipaddress
sys.path.insert(0, "/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

d = tempfile.mkdtemp(); PORT = 8445

def cert(cn, issuer_name, issuer_key, ca=False, san=False, eku=None, serial=None):
    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    pub = issuer_key.public_key() if ca else k.public_key()
    b = (x509.CertificateBuilder().subject_name(n).issuer_name(issuer_name).public_key(pub)
         .serial_number(serial or x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=1))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
    if san:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    c = b.sign(issuer_key, hashes.SHA384())
    open(os.path.join(d, cn+".crt"), "wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(os.path.join(d, cn+".key"), "wb").write(k.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return c

ck = ec.generate_private_key(ec.SECP384R1())
ca = cert("ca", x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")]), ck, ca=True)
srv = cert("localhost", ca.subject, ck, san=True, eku=x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
cli = cert("client", ca.subject, ck, eku=x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
sg = cert("signer", ca.subject, ck, eku=x509.oid.ExtendedKeyUsageOID.CODE_SIGNING)
crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1))
       .next_update(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=1))
       .add_extension(x509.CRLNumber(1), critical=False)
       .sign(ck, hashes.SHA384()))
crl_path = os.path.join(d, "ca.crl")
open(crl_path, "wb").write(crl.public_bytes(serialization.Encoding.PEM))
fp = hashlib.sha256(cli.public_bytes(serialization.Encoding.DER)).hexdigest()
roles = os.path.join(d,"roles.json"); open(roles,"w").write(json.dumps({fp:{"role":"release-verifier","profile_scope":["p"],"status":"active"}}))
db = os.path.join(d,"state.db")
conn=sqlite3.connect(db); conn.executescript(open("/opt/FIM/witness/db/schema.sql").read())
conn.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
  ("p",1,0,0,0,"rootfp","d0",1,dt.datetime.now(dt.timezone.utc).isoformat()))
conn.commit(); conn.close()
root_fp="sha256:"+hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()

def start(extra_env=None):
    env={**os.environ,"PYTHONPATH":"/opt/FIM/witness"}
    for k in ("WITNESS_FAULT_POINT","WITNESS_SLOW_POINT","WITNESS_SLOW_SECONDS"): env.pop(k,None)
    env.update(extra_env or {})
    p=subprocess.Popen([sys.executable,"service/main.py","--db",db,
       "--cert",os.path.join(d,"localhost.crt"),"--key",os.path.join(d,"localhost.key"),
       "--ca",os.path.join(d,"ca.crt"),"--signing-key",os.path.join(d,"signer.key"),
       "--signing-cert",os.path.join(d,"signer.crt"),"--root-fingerprint",root_fp,
       "--roles",roles,"--crl",crl_path,"--host","127.0.0.1","--port",str(PORT)],
       cwd="/opt/FIM/witness", env=env, stdout=subprocess.DEVNULL, stderr=open(os.path.join(d,"server.err"),"a"))
    atexit.register(lambda: (p.terminate(), p.wait(timeout=2)) if p.poll() is None else None)
    last = None
    for _ in range(100):
        try:
            s=ssl.create_default_context(cafile=os.path.join(d,"ca.crt")).wrap_socket(
                __import__("socket").create_connection(("127.0.0.1",PORT),0.3),server_hostname="localhost")
            s.close(); return p
        except Exception as e:
            last = e; time.sleep(0.1)
    print("READINESS LAST ERROR:", last)
    print("SERVER STDERR:", open(os.path.join(d,"server.err")).read()[-800:])
    try:
        p.terminate(); p.wait(timeout=2)
    except Exception:
        p.kill()
    raise RuntimeError("server did not start")

def ctx():
    c=ssl.create_default_context(cafile=os.path.join(d,"ca.crt"))
    c.load_cert_chain(os.path.join(d,"client.crt"),os.path.join(d,"client.key"))
    return c

def advance(req):
    rq=urllib.request.Request("https://localhost:%d/advance/p"%PORT,data=json.dumps(req).encode(),
                              headers={"Content-Type":"application/json"})
    with urllib.request.urlopen(rq,context=ctx(),timeout=10) as r:
        return json.loads(r.read())

def dbstate():
    c=sqlite3.connect(db)
    s={"gen":c.execute("SELECT witness_generation FROM installation_state").fetchone()[0],
       "ledger":c.execute("SELECT request_id,state FROM request_ledger").fetchall(),
       "receipts":c.execute("SELECT request_id FROM receipt_ledger").fetchall()}
    c.close(); return s

req={"request_id":"external-kill","nonce":"n-ext","expected_generation":0,"expected_state_digest":"d0",
     "release_manifest_digest":"rm","source_manifest_digest":"sm","oci_manifest_digest":"om","trust_epoch":1}
results=[]
p=start({"WITNESS_SLOW_POINT":"post_prepared","WITNESS_SLOW_SECONDS":"8"})
out={}
def client_thread():
    try:
        out["r"] = advance(req)
    except Exception as e:
        out["error"] = "%s: %s" % (type(e).__name__, str(e))
t=threading.Thread(target=client_thread,daemon=True); t.start()
deadline=time.time()+6
while time.time()<deadline:
    s=dbstate()
    if any(r[1]=="PREPARED" for r in s["ledger"]): break
    time.sleep(0.1)
else:
    raise AssertionError("PREPARED never became durable")
print("E01 PREPARED durable before external kill:",s["ledger"])
# genuine external termination from parent; no WITNESS_FAULT_POINT is set
assert os.environ.get("WITNESS_FAULT_POINT") is None
p.kill(); p.wait(timeout=5)
print("E02 externally killed service with SIGKILL, returncode:",p.returncode)
s=dbstate()
ok=s["gen"]==0 and s["ledger"]==[("external-kill","PREPARED")] and s["receipts"]==[]
print(("PASS" if ok else "FAIL"),"E03 state after external kill",s); results.append(ok)
p=start(); time.sleep(0.4)
res=advance(req)
s2=dbstate()
ok=res.get("status")=="committed" and s2["gen"]==1 and len(s2["receipts"])==1
print(("PASS" if ok else "FAIL"),"E04 retry after external kill commits",s2)
results.append(ok)
p.terminate(); p.wait(timeout=5)
print("EXTERNAL SIGKILL TEST:","PASS" if all(results) else "FAIL")
