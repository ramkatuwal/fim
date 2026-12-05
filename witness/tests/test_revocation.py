import sys, os, tempfile, datetime as dt, subprocess, json
sys.path.insert(0,"/opt/FIM")
import importlib.util
spec=importlib.util.spec_from_file_location("wav","/opt/FIM/scripts/release/witness-aware-verifier.py")
wav=importlib.util.module_from_spec(spec); spec.loader.exec_module(wav)
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

d=tempfile.mkdtemp()
ck=ec.generate_private_key(ec.SECP384R1()); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")])
ca=(x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(ck.public_key())
    .serial_number(x509.random_serial_number()).not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=1))
    .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True,path_length=None),critical=True)
    .add_extension(x509.KeyUsage(digital_signature=True,key_cert_sign=True,crl_sign=True,content_commitment=False,
        key_encipherment=False,data_encipherment=False,key_agreement=False,encipher_only=False,decipher_only=False),critical=True)
    .sign(ck,hashes.SHA384()))
sk=ec.generate_private_key(ec.SECP384R1()); sn=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"signer")])
signer=(x509.CertificateBuilder().subject_name(sn).issuer_name(ca.subject).public_key(sk.public_key())
    .serial_number(x509.random_serial_number()).not_valid_before(dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=1))
    .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
    .sign(ck,hashes.SHA384()))
for nm,obj in (("ca",ca),("signer",signer)):
    open(os.path.join(d,nm+".pem"),"wb").write(obj.public_bytes(serialization.Encoding.PEM))
ca_pem=os.path.join(d,"ca.pem"); signer_pem=os.path.join(d,"signer.pem")

def write_crl(name, serials=(), last=None, nxt=None, key=None):
    last=last or dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=1)
    nxt=nxt or dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=1)
    b=(x509.CertificateRevocationListBuilder().issuer_name(ca.subject).last_update(last).next_update(nxt)
       .add_extension(x509.CRLNumber(2),critical=False))
    for s in serials:
        b=b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s)
            .revocation_date(dt.datetime.now(dt.timezone.utc)-dt.timedelta(hours=1))
            .build(ck))
    c=b.sign(key or ck,hashes.SHA384())
    p=os.path.join(d,name); open(p,"wb").write(c.public_bytes(serialization.Encoding.PEM)); return p

results=[]
def expect_fail(label, fn):
    try: fn(); print("FAIL",label); results.append(False)
    except Exception as e: print("PASS",label,"->",str(e)[:80]); results.append(True)

clean=write_crl("clean.crl")
expect_fail("stale CRL rejected", lambda: wav.validate_crl(write_crl("stale.crl",nxt=dt.datetime.now(dt.timezone.utc)-dt.timedelta(hours=1)),ca_pem))
expect_fail("future-dated CRL rejected", lambda: wav.validate_crl(write_crl("future.crl",last=dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=2)),ca_pem))
wrong_key=ec.generate_private_key(ec.SECP384R1())
expect_fail("forged CRL signature rejected", lambda: wav.validate_crl(write_crl("forged.crl",key=wrong_key),ca_pem))
expect_fail("CRL older than max_age rejected", lambda: wav.validate_crl(write_crl("old.crl",last=dt.datetime.now(dt.timezone.utc)-dt.timedelta(days=3)),ca_pem,max_age=86400))
try:
    wav.validate_crl(clean,ca_pem); print("PASS fresh CRL accepted"); results.append(True)
except Exception as e: print("FAIL fresh CRL:",e); results.append(False)
revoked=write_crl("revoked.crl",serials=(signer.serial_number,))
expect_fail("revoked signer cert rejected", lambda: wav.validate_signer_chain(signer_pem,ca_pem,revoked))
try:
    wav.validate_signer_chain(signer_pem,ca_pem,clean); print("PASS unrevoked signer accepted"); results.append(True)
except Exception as e: print("FAIL unrevoked signer:",e); results.append(False)
r=subprocess.run([sys.executable,"/opt/FIM/scripts/release/witness-aware-verifier.py","--witness-url","x","--help"],capture_output=True,text=True)
# help always succeeds; check required flag present
ok="--witness-crl" in r.stdout
print(("PASS" if ok else "FAIL"),"--witness-crl declared required"); results.append(ok)
print("REVOCATION TESTS:","PASS" if all(results) else "FAIL")
