import hashlib, json, os, subprocess, tempfile
from protocol.canonical import canonical_bytes

SIGNATURE_FIELDS = ("root_signature", "approver_signatures")

def token_body(token):
    return {k: v for k, v in token.items() if k not in SIGNATURE_FIELDS}

def token_digest(token):
    return hashlib.sha256(canonical_bytes(token_body(token))).hexdigest()

def verify_cms(signature_hex, content_bytes, cert_pem, ca_pem=None):
    if ca_pem is None:
        ca_pem = cert_pem
    with tempfile.TemporaryDirectory() as d:
        cp = os.path.join(d, "cert.pem"); open(cp, "wb").write(cert_pem)
        sp = os.path.join(d, "sig.der"); open(sp, "wb").write(bytes.fromhex(signature_hex))
        ip = os.path.join(d, "content"); open(ip, "wb").write(content_bytes)
        cmd = ["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sp,
               "-content", ip, "-certfile", cp, "-purpose", "any", "-out", os.path.join(d, "out")]
        if ca_pem is not None:
            cap = os.path.join(d, "ca.pem"); open(cap, "wb").write(ca_pem)
            cmd += ["-CAfile", cap]
        r = subprocess.run(cmd, capture_output=True)
        return r.returncode == 0
