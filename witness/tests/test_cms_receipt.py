import os, tempfile, sys, json, hashlib, subprocess, datetime as dt
sys.path.insert(0, "/opt/FIM")
sys.path.insert(0, "/opt/FIM/witness")
from protocol.canonical import canonical_bytes
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

d = tempfile.mkdtemp()
ca_key = ec.generate_private_key(ec.SECP384R1())
ca_cert = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"witness-ca")]))
    .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"witness-ca")]))
    .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(dt.datetime.now(dt.timezone.utc))
    .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"root.pem"),"wb").write(ca_cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"ca.key"),"wb").write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

sign_key = ec.generate_private_key(ec.SECP384R1())
sign_cert = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"witness-signer")]))
    .issuer_name(ca_cert.subject).public_key(sign_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(dt.datetime.now(dt.timezone.utc))
    .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"signer.pem"),"wb").write(sign_cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"sign.key"),"wb").write(sign_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

# create receipt body
body = {
    "schema": "fibermap.security-state-witness.v1",
    "witnessRootFingerprint": "sha256:" + hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    "signerCertificateFingerprint": "sha256:" + hashlib.sha256(sign_cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    "requestId": "req-123",
    "requestNonce": "nonce-123",
    "issuedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
    "expiresAt": (dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=1)).isoformat(),
    "releaseManifestSha256": "abcd1234",
    "localSecurityFloorSha256": "floor123",
    "trustStateSha256": "trust123",
    "trustStateSequence": 5,
    "witnessSequence": 10,
    "previousWitnessReceiptSha256": "prev123",
}
body_bytes = canonical_bytes(body)
open(os.path.join(d,"receipt.json"),"wb").write(body_bytes)

# sign with openssl
sig_path = os.path.join(d,"receipt.der")
subprocess.run(["openssl","cms","-sign","-binary","-inform","DER","-in",os.path.join(d,"receipt.json"),
    "-signer",os.path.join(d,"signer.pem"),"-inkey",os.path.join(d,"sign.key"),
    "-out",sig_path,"-outform","DER","-nodetach"], check=True)

print("valid receipt signed, verifying...")
# verify
out_path = os.path.join(d,"out.json")
subprocess.run(["openssl","cms","-verify","-binary","-inform","DER","-in",sig_path,
    "-content",os.path.join(d,"receipt.json"),"-CAfile",os.path.join(d,"root.pem"),
    "-certfile",os.path.join(d,"signer.pem"),"-out",out_path,"-purpose","any"], check=True)
print("valid CMS verification PASS")

# tamper payload
tampered = body_bytes.replace(b"abcd1234", b"xxxxxxxx")
open(os.path.join(d,"receipt_tampered.json"),"wb").write(tampered)
try:
    subprocess.run(["openssl","cms","-verify","-binary","-inform","DER","-in",sig_path,
        "-content",os.path.join(d,"receipt_tampered.json"),"-CAfile",os.path.join(d,"root.pem"),
        "-certfile",os.path.join(d,"signer.pem"),"-out",os.path.join(d,"out2.json"),"-purpose","any"], check=True)
    print("FAIL: tampered accepted")
    sys.exit(1)
except subprocess.CalledProcessError:
    print("tampered payload rejected PASS")

# tamper signature
import os as _os
sig = open(sig_path,"rb").read()
sig_tampered = bytearray(sig)
sig_tampered[-1] ^= 1
open(os.path.join(d,"sig_tampered.der"),"wb").write(sig_tampered)
try:
    subprocess.run(["openssl","cms","-verify","-binary","-inform","DER","-in",os.path.join(d,"sig_tampered.der"),
        "-content",os.path.join(d,"receipt.json"),"-CAfile",os.path.join(d,"root.pem"),
        "-certfile",os.path.join(d,"signer.pem"),"-out",os.path.join(d,"out3.json"),"-purpose","any"], check=True)
    print("FAIL: tampered sig accepted")
    sys.exit(1)
except subprocess.CalledProcessError:
    print("tampered signature rejected PASS")

# untrusted signer - different CA
untrusted_ca_key = ec.generate_private_key(ec.SECP384R1())
untrusted_ca = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"untrusted-ca")]))
    .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"untrusted-ca")]))
    .public_key(untrusted_ca_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(dt.datetime.now(dt.timezone.utc))
    .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(untrusted_ca_key, hashes.SHA384()))
untrusted_key = ec.generate_private_key(ec.SECP384R1())
untrusted_cert = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"untrusted-signer")]))
    .issuer_name(untrusted_ca.subject).public_key(untrusted_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(dt.datetime.now(dt.timezone.utc))
    .not_valid_after(dt.datetime.now(dt.timezone.utc)+dt.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .sign(untrusted_ca_key, hashes.SHA384()))
open(os.path.join(d,"untrusted_ca.pem"),"wb").write(untrusted_ca.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"untrusted.pem"),"wb").write(untrusted_cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"untrusted.key"),"wb").write(untrusted_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
sig2 = os.path.join(d,"sig2.der")
subprocess.run(["openssl","cms","-sign","-binary","-inform","DER","-in",os.path.join(d,"receipt.json"),
    "-signer",os.path.join(d,"untrusted.pem"),"-inkey",os.path.join(d,"untrusted.key"),
    "-out",sig2,"-outform","DER","-nodetach"], check=True)
try:
    # verify with original root CA should fail (different CA chain)
    subprocess.run(["openssl","cms","-verify","-binary","-inform","DER","-in",sig2,
        "-content",os.path.join(d,"receipt.json"),"-CAfile",os.path.join(d,"root.pem"),
        "-certfile",os.path.join(d,"untrusted.pem"),"-out",os.path.join(d,"out4.json"),"-purpose","any"], check=True)
    print("FAIL: untrusted signer accepted")
    sys.exit(1)
except subprocess.CalledProcessError:
    print("untrusted signer (different CA) rejected PASS")

print("ALL CMS RECEIPT TESTS PASS")
