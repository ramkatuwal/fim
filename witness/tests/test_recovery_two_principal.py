import os, sys, json, tempfile, datetime as dt, sqlite3, hashlib, subprocess
sys.path.insert(0, "/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from auth.signer import EcdsaSigner
from recovery.authorization import token_body, token_digest
from protocol.canonical import canonical_bytes
from service.handler import Handler, WitnessError

d = tempfile.mkdtemp()
_counter = [0]

def identity(cn):
    k = ec.generate_private_key(ec.SECP384R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
         .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
         .sign(k, hashes.SHA384()))
    return k, c.public_bytes(serialization.Encoding.PEM)

def cms_sign(key, cert_pem, data):
    kp=os.path.join(d,"k.pem"); open(kp,"wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    cp=os.path.join(d,"c.pem"); open(cp,"wb").write(cert_pem)
    ip=os.path.join(d,"in"); open(ip,"wb").write(data)
    op=os.path.join(d,"out.der")
    r=subprocess.run(["openssl","cms","-sign","-binary","-nodetach","-in",ip,"-signer",cp,"-inkey",kp,"-outform","DER","-out",op],capture_output=True)
    assert r.returncode==0, r.stderr
    return open(op,"rb").read().hex()

root_key, root_pem = identity("recovery-root")
a1_key, a1_pem = identity("approver-1")
a2_key, a2_pem = identity("approver-2")
fp = lambda pem: hashlib.sha256(x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)).hexdigest()
a1fp, a2fp = fp(a1_pem), fp(a2_pem)

# DB + state
db=os.path.join(d,"s.db")
conn=sqlite3.connect(db); conn.executescript(open("/opt/FIM/witness/db/schema.sql").read())
conn.execute("INSERT INTO installation_state(installation_profile_id,trust_epoch,witness_generation,minimum_release_sequence,highest_accepted_release_sequence,root_fingerprint,current_state_digest,schema_version,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
    ("p",1,0,5,10,"rf","state-0",1,dt.datetime.now(dt.timezone.utc).isoformat()))
conn.commit(); conn.close()

# receipt signer (not used for recovery, but Handler requires one)
sk = ec.generate_private_key(ec.SECP384R1())
sn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"signer")])
sc = (x509.CertificateBuilder().subject_name(sn).issuer_name(sn).public_key(sk.public_key())
      .serial_number(x509.random_serial_number()).not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=1))
      .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
      .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(sk,hashes.SHA384()))
spem=sc.public_bytes(serialization.Encoding.PEM); open(os.path.join(d,"sk.pem"),"wb").write(sk.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())); open(os.path.join(d,"sc.pem"),"wb").write(spem)
signer=EcdsaSigner(os.path.join(d,"sk.pem"),cert_path=os.path.join(d,"sc.pem"))

h=Handler(db, signer, "rf", approver_certs={a1fp:a1_pem,a2fp:a2_pem}, recovery_root_cert_pem=root_pem)

def make_token(**overrides):
    future=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=1)).isoformat()
    _counter[0]+=1
    tid="tok-"+str(_counter[0])
    body={"token_id":tid,"profile_id":"p","current_generation":0,"current_state_digest":"state-0",
          "target_minimum_sequence":2,"target_release_manifest_digest":"rm","target_oci_manifest_digest":"om",
          "reason":"host compromise recovery — résumé","expiry":future,"nonce":"nonce-1",
          "approver_identities":[a1fp,a2fp]}
    body.update(overrides)
    dg=token_digest(body).encode()
    body["approver_signatures"]={a1fp:cms_sign(a1_key,a1_pem,dg),a2fp:cms_sign(a2_key,a2_pem,dg)}
    body["root_signature"]=cms_sign(root_key,root_pem,canonical_bytes(token_body(body)))
    return body

def register(t):
    conn=sqlite3.connect(db)
    conn.execute("INSERT OR REPLACE INTO recovery_authorization(token_id,profile_id,current_generation,current_state_digest,target_minimum_sequence,target_release_manifest_digest,target_oci_manifest_digest,reason,expiry,approver_identities,nonce,created_at,token_body) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (t["token_id"],t["profile_id"],t["current_generation"],t["current_state_digest"],t["target_minimum_sequence"],t["target_release_manifest_digest"],t["target_oci_manifest_digest"],t["reason"],t["expiry"],json.dumps(t["approver_identities"]),t["nonce"],dt.datetime.now(dt.timezone.utc).isoformat(),json.dumps(t)))
    conn.commit(); conn.close()

def expect(code, fn):
    try:
        fn(); print("FAIL expected", code); return False
    except WitnessError as e:
        ok=e.code==code; print(("PASS" if ok else "FAIL")+" "+code+" (got "+e.code+")"); return ok

results=[]
t=make_token(); register(t)
results.append(expect("actor_not_approver", lambda: h.recover("p",t,"unknown-actor","recovery-approver")))
results.append(expect("forbidden_role", lambda: h.recover("p",t,a1fp,"state-operator")))
t_single=make_token(approver_identities=[a1fp]); register(t_single)
results.append(expect("insufficient_recovery_approvers", lambda: h.recover("p",t_single,a1fp,"recovery-approver")))
t_badsig=make_token(); t_badsig["approver_signatures"]={a1fp:cms_sign(a1_key,a1_pem,b"wrong"),a2fp:t["approver_signatures"][a2fp]}; t_badsig["root_signature"]=cms_sign(root_key,root_pem,canonical_bytes(token_body(t_badsig))); register(t_badsig)
results.append(expect("invalid_approver_signature", lambda: h.recover("p",t_badsig,a1fp,"recovery-approver")))
t_badroot=make_token(); t_badroot["root_signature"]=cms_sign(a1_key,a1_pem,canonical_bytes(token_body(t_badroot))); register(t_badroot)
results.append(expect("invalid_recovery_root_signature", lambda: h.recover("p",t_badroot,a1fp,"recovery-approver")))
t_exp=make_token(expiry=(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1)).isoformat()); register(t_exp)
results.append(expect("recovery_token_expired", lambda: h.recover("p",t_exp,a1fp,"recovery-approver")))
t_stale=make_token(current_state_digest="wrong"); register(t_stale)
results.append(expect("stale_recovery_context", lambda: h.recover("p",t_stale,a1fp,"recovery-approver")))
# valid
r=h.recover("p",t,a1fp,"recovery-approver")
print("PASS valid two-principal recovery:", r)
results.append(r["status"]=="recovered")
results.append(expect("token_already_consumed", lambda: h.recover("p",t,a1fp,"recovery-approver")))
conn=sqlite3.connect(db); row=conn.execute("SELECT trust_epoch,minimum_release_sequence,witness_generation FROM installation_state").fetchone(); conn.close()
print("state after recovery: epoch/min/gen", row)
results.append(row==(2,2,1))
print("TWO-PRINCIPAL RECOVERY:","PASS" if all(results) else "FAIL")
