import os, sys, json, tempfile, datetime as dt, sqlite3, hashlib, subprocess, time, ssl, urllib.request
sys.path.insert(0, "/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
import ipaddress

d = tempfile.mkdtemp()

def cert(cn, issuer_name, issuer_key, ca=False, san=False, eku=None):
    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    b = (x509.CertificateBuilder().subject_name(n).issuer_name(issuer_name).public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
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
    return k, c

_ca_key = ec.generate_private_key(ec.SECP384R1())
ck, ca = cert("ca", x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")]), _ca_key, ca=True)
sk, srv = cert("localhost", ca.subject, ck, san=True, eku=x509.oid.ExtendedKeyUsageOID.SERVER_AUTH)
kk, cli = cert("client", ca.subject, ck, eku=x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH)
gk, sg = cert("signer", ca.subject, ck, eku=x509.oid.ExtendedKeyUsageOID.CODE_SIGNING)
for name, key, c in (("ca",ck,ca),("srv",sk,srv),("cli",kk,cli),("sign",gk,sg)):
    open(os.path.join(d,name+".crt"),"wb").write(c.public_bytes(serialization.Encoding.PEM))
    open(os.path.join(d,name+".key"),"wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
crl = (x509.CertificateRevocationListBuilder().issuer_name(ca.subject)
       .last_update(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1))
       .next_update(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=1))
       .add_extension(x509.CRLNumber(1), critical=False)
       .sign(ck, hashes.SHA384()))
crl_path = os.path.join(d, "ca.crl")
open(crl_path, "wb").write(crl.public_bytes(serialization.Encoding.PEM))
fp = lambda c: hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()
roles = os.path.join(d,"roles.json"); open(roles,"w").write(json.dumps({fp(cli):{"role":"release-verifier","profile_scope":["p"],"status":"active"}}))
root_fp = "sha256:"+fp(ca)

def fresh_db():
    p=os.path.join(d,"s-"+str(abs(hash(str(dt.datetime.now()))))+".db")
    c=sqlite3.connect(p); c.executescript(open("/opt/FIM/witness/db/schema.sql").read())
    c.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ("p",1,0,0,0,root_fp,"d0",1,dt.datetime.now(dt.timezone.utc).isoformat()))
    c.commit(); c.close(); return p

def start(db, port, fault=None):
    env={**os.environ,"PYTHONPATH":"/opt/FIM/witness"}
    if fault: env["WITNESS_FAULT_POINT"]=fault
    else: env.pop("WITNESS_FAULT_POINT",None)
    p=subprocess.Popen([sys.executable,"service/main.py","--db",db,
        "--cert",os.path.join(d,"srv.crt"),"--key",os.path.join(d,"srv.key"),
        "--ca",os.path.join(d,"ca.crt"),"--signing-key",os.path.join(d,"sign.key"),
        "--signing-cert",os.path.join(d,"sign.crt"),"--witness-identity","w",
        "--root-fingerprint",root_fp,"--roles",roles,"--crl",crl_path,"--port",str(port)],
        cwd="/opt/FIM/witness",env=env,stdout=subprocess.DEVNULL,stderr=open(os.path.join(d,"server.err"),"a"))
    for _ in range(60):
        try:
            c=ssl.create_default_context(cafile=os.path.join(d,"ca.crt"))
            s=c.wrap_socket(__import__("socket").create_connection(("127.0.0.1",port),0.3),server_hostname="localhost"); s.close(); break
        except Exception: time.sleep(0.1)
    return p

def stop(p):
    try: p.terminate(); p.wait(timeout=5)
    except Exception: p.kill(); p.wait()

def advance(port, req):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(os.path.join(d,"ca.crt"))
    ctx.load_cert_chain(os.path.join(d,"cli.crt"),os.path.join(d,"cli.key"))
    data=json.dumps(req).encode()
    rq=urllib.request.Request("https://localhost:%d/advance/p"%port,data=data,headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(rq,context=ctx,timeout=5) as r:
            return r.status, json.loads(r.read())
    except Exception as e:
        return None, str(e)

def state(db):
    c=sqlite3.connect(db); c.row_factory=sqlite3.Row
    s=dict(c.execute("SELECT witness_generation,trust_epoch,current_state_digest FROM installation_state").fetchone())
    s["ledger"]=c.execute("SELECT state FROM request_ledger").fetchall()
    s["receipts"]=c.execute("SELECT receipt_digest FROM receipt_ledger").fetchall()
    c.close(); return s

results=[]
for i,point in enumerate(("pre_prepared","post_prepared","post_signing","post_commit")):
    port=8500+i; db=fresh_db(); rid="crash-"+point
    req={"request_id":rid,"nonce":"n-"+point,"expected_generation":0,"expected_state_digest":"d0",
         "release_manifest_digest":"rm","source_manifest_digest":"sm","oci_manifest_digest":"om","trust_epoch":1}
    p=start(db,port,fault=point); time.sleep(0.6)
    status,resp=advance(port,req)
    try: p.wait(timeout=10)
    except Exception: stop(p)
    s=state(db)
    expected_gen = 1 if point=="post_commit" else 0
    expected_receipts = 1 if point=="post_commit" else 0
    print("%s: killed at %s, gen=%s receipts=%s ledger=%s"%(point,p.returncode,s["witness_generation"],len(s["receipts"]),[r[0] for r in s["ledger"]]))
    ok = s["witness_generation"]==expected_gen and len(s["receipts"])==expected_receipts
    if point in ("post_prepared","post_signing"):
        ok = ok and [r[0] for r in s["ledger"]]==["PREPARED"]
    if point=="pre_prepared":
        ok = ok and len(s["ledger"])==0
    print("  state-after-kill:", "PASS" if ok else "FAIL")
    results.append(ok)
    # restart without fault and retry
    p=start(db,port); time.sleep(0.4)
    status,resp=advance(port,req); stop(p)
    s2=state(db)
    ok2 = status==200 and resp.get("status")=="committed" and s2["witness_generation"]==1 and len(s2["receipts"])==1
    print("  retry-after-restart:", "PASS" if ok2 else "FAIL", "(status",status, "resp",str(resp)[:160], ")")
    if not ok2:
        print("  server stderr:", open(os.path.join(d,"server.err")).read()[-1200:])
    results.append(ok2)

print("PROCESS-KILL CRASH TESTS:","PASS" if all(results) else "FAIL")
