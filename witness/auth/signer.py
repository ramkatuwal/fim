import os, subprocess, tempfile, hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class EcdsaSigner:
    def __init__(self, key_path, cert_path=None):
        with open(key_path, "rb") as f:
            self.key = serialization.load_pem_private_key(f.read(), password=None)
        self.key_path = key_path
        self.cert_path = cert_path

    def sign(self, data):
        sig = self.key.sign(data, ec.ECDSA(hashes.SHA384()))
        return sig.hex()

    def sign_cms(self, data):
        """Standards-based detached CMS/X.509 signature over the exact bytes.

        Returns the DER signature as hex. Requires a signer certificate path.
        """
        if not self.cert_path:
            raise RuntimeError("signer certificate not configured for CMS")
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(data)
            content_path = f.name
        sig_path = content_path + ".der"
        try:
            subprocess.run([
                "openssl", "cms", "-sign", "-binary", "-nodetach",
                "-in", content_path, "-signer", self.cert_path,
                "-inkey", self.key_path, "-outform", "DER", "-out", sig_path,
            ], check=True, capture_output=True)
            with open(sig_path, "rb") as f:
                return f.read().hex()
        finally:
            for p in (content_path, sig_path):
                try:
                    os.unlink(p)
                except FileNotFoundError:
                    pass

    def signer_fingerprint(self):
        """SHA-256 fingerprint of the signer certificate, or public key if no cert."""
        if self.cert_path:
            out = subprocess.run([
                "openssl", "x509", "-in", self.cert_path, "-noout", "-fingerprint", "-sha256"
            ], check=True, capture_output=True, text=True).stdout.strip()
            return "sha256:" + out.split("=", 1)[1].replace(":", "").lower()
        der = self.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        return "sha256:" + hashlib.sha256(der).hexdigest()

    def public_pem(self):
        return self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
