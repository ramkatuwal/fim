import os, tempfile, subprocess, time, json, ssl, urllib.request, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from auth.signer import EcdsaSigner
from db.database import connect, init_schema

def gen_key():
    return ec.generate_private_key(ec.SECP384R1())

def self_signed_cert(key, cn):
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(__import__("datetime").datetime.now(__import__("datetime").timezone.utc))
            .not_valid_after(__import__("datetime").datetime.now(__import__("datetime").timezone.utc)+__import__("datetime").timedelta(days=365))
            .sign(key, hashes.SHA384()))
    return cert

def test_db_init():
    d = tempfile.mkdtemp()
    db = os.path.join(d, "t.db")
    c = connect(db)
    init_schema(c)
    assert c.execute("SELECT count(*) FROM schema_version").fetchone()[0] >= 1
    c.close()
    print("DB init OK")

if __name__ == "__main__":
    test_db_init()
    print("basic tests passed")
