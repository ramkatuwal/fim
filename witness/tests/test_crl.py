import os, tempfile, sys, datetime, ssl, urllib.request
sys.path.insert(0, "/opt/FIM/witness")
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

d = tempfile.mkdtemp()
ca_key = ec.generate_private_key(ec.SECP384R1())
ca_cert = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")]))
    .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"ca")]))
    .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"ca.crt"),"wb").write(ca_cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"ca.key"),"wb").write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

# leaf cert
leaf_key = ec.generate_private_key(ec.SECP384R1())
leaf_cert = (x509.CertificateBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"leaf")]))
    .issuer_name(ca_cert.subject).public_key(leaf_key.public_key())
    .serial_number(12345)
    .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    .not_valid_after(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"leaf.crt"),"wb").write(leaf_cert.public_bytes(serialization.Encoding.PEM))
open(os.path.join(d,"leaf.key"),"wb").write(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

# CRL revoking leaf
crl = (x509.CertificateRevocationListBuilder()
    .issuer_name(ca_cert.subject)
    .last_update(datetime.datetime.now(datetime.timezone.utc))
    .next_update(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=7))
    .add_revoked_certificate(x509.RevokedCertificateBuilder()
        .serial_number(12345)
        .revocation_date(datetime.datetime.now(datetime.timezone.utc))
        .build())
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"revoked.crl"),"wb").write(crl.public_bytes(serialization.Encoding.PEM))

# empty CRL
empty_crl = (x509.CertificateRevocationListBuilder()
    .issuer_name(ca_cert.subject)
    .last_update(datetime.datetime.now(datetime.timezone.utc))
    .next_update(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(days=7))
    .sign(ca_key, hashes.SHA384()))
open(os.path.join(d,"empty.crl"),"wb").write(empty_crl.public_bytes(serialization.Encoding.PEM))

print("CRL fixtures generated in", d)
print("leaf serial:", 12345)
print("CRL entries:", len(list(crl)))
print("CRL TEST FIXTURES OK")
