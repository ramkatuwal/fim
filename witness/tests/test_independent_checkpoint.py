import os, sys, sqlite3, tempfile, datetime as dt, subprocess, hashlib, json
sys.path.insert(0,"/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from recovery.recovery import checkpoint_digest, canonical_checkpoint, reconcile
d=tempfile.mkdtemp()
# separately controlled simulated authority identity
k=ec.generate_private_key(ec.SECP384R1()); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"independent-checkpoint-authority")])
c=(x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
   .serial_number(x509.random_serial_number()).not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=1))
   .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
   .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(k,hashes.SHA384()))
cert=c.public_bytes(serialization.Encoding.PEM); open(d+"/auth.pem","wb").write(cert)

def sign(body):
    kp=d+"/k.pem"; open(kp,"wb").write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    cp=d+"/c.pem"; open(cp,"wb").write(cert)
    ip=d+"/body"; open(ip,"wb").write(canonical_checkpoint(body))
    op=d+"/sig.der"
    r=subprocess.run(["openssl","cms","-sign","-binary","-nodetach","-in",ip,"-signer",cp,"-inkey",kp,"-outform","DER","-out",op],capture_output=True)
    assert r.returncode==0, r.stderr
    return open(op,"rb").read().hex()

db=d+"/s.db"; conn=sqlite3.connect(db); conn.row_factory=sqlite3.Row
conn.execute("CREATE TABLE installation_state(installation_profile_id TEXT PRIMARY KEY,trust_epoch INTEGER,witness_generation INTEGER,minimum_release_sequence INTEGER,highest_accepted_release_sequence INTEGER,root_fingerprint TEXT,current_state_digest TEXT,schema_version INTEGER,updated_at TEXT)")
conn.execute("INSERT INTO installation_state VALUES (?,?,?,?,?,?,?,?,?)",("p",1,7,4,9,"rootfp","digest7",1,dt.datetime.now().isoformat()))
conn.commit(); row=conn.execute("SELECT * FROM installation_state").fetchone(); conn.close()
cp={"profile":"p","digest":checkpoint_digest(row),"min_generation":7,"generated_at":dt.datetime.now(dt.timezone.utc).isoformat()}
cp["signature"]=sign(cp)
results=[]
def check(label, cp, cert_pem, expect_allow):
    r=reconcile(db,cp,cert_pem); ok=r["allow"]==expect_allow
    print(("PASS" if ok else "FAIL"),label,r)
    results.append(ok)
check("valid independently signed checkpoint",cp,cert,True)
unsigned={k:v for k,v in cp.items() if k!="signature"}
check("unsigned checkpoint rejected",unsigned,cert,False)
tampered=dict(cp); tampered["min_generation"]=99
check("tampered signed checkpoint rejected",tampered,cert,False)
wrong=dict(cp); wrong["digest"]="deadbeef"; wrong["signature"]=sign(wrong)
check("digest mismatch rejected",wrong,cert,False)
behind=dict(cp); behind["min_generation"]=8; behind["signature"]=sign(behind)
check("behind checkpoint rejected",behind,cert,False)
other_k=ec.generate_private_key(ec.SECP384R1()); on=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"other")])
other=(x509.CertificateBuilder().subject_name(on).issuer_name(on).public_key(other_k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=1)).not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365)).add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True).sign(other_k,hashes.SHA384())).public_bytes(serialization.Encoding.PEM)
check("checkpoint from other authority rejected",cp,other,False)
check("missing authority cert rejected",cp,None,False)
print("INDEPENDENT CHECKPOINT (SIMULATED AUTHORITY):","PASS" if all(results) else "FAIL")
print("NOTE: simulation only; physical independent host/admin not established.")
