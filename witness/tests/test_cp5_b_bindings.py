import os, tempfile, sys, json, hashlib, subprocess, datetime as dt, importlib.util
sys.path.insert(0, "/opt/FIM/witness")
from protocol.canonical import canonical_bytes

VERIFIER = "/opt/FIM/scripts/release/witness-aware-verifier.py"
spec = importlib.util.spec_from_file_location("witness_aware_verifier", VERIFIER)
wav = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wav)

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

d = tempfile.mkdtemp()

ca_key = ec.generate_private_key(ec.SECP384R1())
ca = (x509.CertificateBuilder()
      .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-ca")]))
      .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-ca")]))
      .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
      .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
      .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
          content_commitment=False, key_encipherment=False, data_encipherment=False,
          key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
      .sign(ca_key, hashes.SHA384()))
root_pem = os.path.join(d, "root.pem")
open(root_pem, "wb").write(ca.public_bytes(serialization.Encoding.PEM))

signer_key = ec.generate_private_key(ec.SECP384R1())
signer = (x509.CertificateBuilder()
          .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "witness-signer")]))
          .issuer_name(ca.subject).public_key(signer_key.public_key())
          .serial_number(x509.random_serial_number())
          .not_valid_before(dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1))
          .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365))
          .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
          .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
          .sign(ca_key, hashes.SHA384()))
signer_pem = os.path.join(d, "signer.pem")
open(signer_pem, "wb").write(signer.public_bytes(serialization.Encoding.PEM))
signer_key_pem = os.path.join(d, "signer.key")
open(signer_key_pem, "wb").write(signer_key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

root_fp = "sha256:" + hashlib.sha256(ca.public_bytes(serialization.Encoding.DER)).hexdigest()
signer_fp = "sha256:" + hashlib.sha256(signer.public_bytes(serialization.Encoding.DER)).hexdigest()

expected = {
    "schema": wav.RECEIPT_SCHEMA,
    "requestId": "req-001",
    "requestNonce": "nonce-abcdef0123456789",
    "installationProfileId": "profile-alpha",
    "witnessIdentity": "witness-node-1",
    "releaseManifestSha256": "release-manifest-sha256",
    "sourceManifestSha256": "source-manifest-sha256",
    "ociManifestSha256": "oci-manifest-sha256",
    "ociConfigSha256": "oci-config-sha256",
    "requestDigestSha256": "request-digest-sha256",
    "protocolVersion": "fibermap-witness.v1",
    "trustEpoch": 3,
    "witnessGeneration": 42,
    "stateDigest": "state-digest-sha256",
    "releaseSequence": 7,
    "witnessSequence": 99,
    "minimumReleaseSequence": 1,
    "witnessRootFingerprint": root_fp,
    "signerCertificateFingerprint": signer_fp,
    "issuedAt": (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)).isoformat(),
    "expiresAt": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat(),
}


def cms_sign_and_verify(receipt):
    """CMS-sign the receipt with the authorized signer, then prove CMS verification succeeds."""
    body_b = canonical_bytes(receipt)
    rp = os.path.join(d, "body-%s.json" % hashlib.sha256(body_b).hexdigest()[:8])
    with open(rp, "wb") as f:
        f.write(body_b)
    sig = rp + ".der"
    subprocess.run(["openssl", "cms", "-sign", "-binary", "-inform", "DER", "-in", rp,
                    "-signer", signer_pem, "-inkey", signer_key_pem,
                    "-out", sig, "-outform", "DER", "-nodetach"], check=True)
    out = rp + ".out"
    vr = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sig,
                         "-content", rp, "-CAfile", root_pem, "-certfile", signer_pem,
                         "-out", out, "-purpose", "any"], capture_output=True, text=True)
    if vr.returncode != 0:
        raise RuntimeError("CMS verify unexpectedly failed: " + vr.stderr)
    return True


cases = [
    ("B01", "requestId", "req-wrong", "wrong request ID"),
    ("B02", "requestNonce", "nonce-wrong", "wrong nonce"),
    ("B03", "installationProfileId", "profile-bravo", "wrong installation profile"),
    ("B04", "witnessIdentity", "witness-node-evil", "wrong witness identity"),
    ("B05", "releaseManifestSha256", "release-manifest-wrong", "wrong release-manifest digest"),
]

# B06 baseline: valid matching receipt
baseline = dict(expected)
assert cms_sign_and_verify(baseline)
assert wav.validate_receipt_bindings(baseline, expected) is True
print("B06 valid matching receipt accepted: PASS")

for cid, field, bad_value, desc in cases:
    receipt = dict(expected)
    receipt[field] = bad_value
    # prove the modified receipt still has a valid CMS signature from the authorized signer
    assert cms_sign_and_verify(receipt), "%s CMS should be valid" % cid
    try:
        wav.validate_receipt_bindings(receipt, expected)
        print("%s %s: FAIL (accepted)" % (cid, desc))
        sys.exit(1)
    except wav.BindingReject as e:
        print("%s %s: PASS (rejected: %s; CMS signature valid)" % (cid, desc, e))

print("ALL CP5-B BINDING TESTS PASSED")
