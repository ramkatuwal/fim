import sqlite3, os, subprocess, tempfile
from protocol.canonical import canonical_bytes, canonical_digest

def checkpoint_digest(state_row):
    payload = {
        "profile": state_row["installation_profile_id"],
        "gen": state_row["witness_generation"],
        "min": state_row["minimum_release_sequence"],
        "high": state_row["highest_accepted_release_sequence"],
        "digest": state_row["current_state_digest"],
        "epoch": state_row["trust_epoch"],
    }
    return canonical_digest(payload)

def canonical_checkpoint(checkpoint):
    return canonical_bytes({k: v for k, v in checkpoint.items() if k != "signature"})

def verify_checkpoint_signature(checkpoint, authority_cert_pem):
    sig = checkpoint.get("signature")
    if not sig or not authority_cert_pem:
        return False
    with tempfile.TemporaryDirectory() as d:
        cp = os.path.join(d, "authority.pem"); open(cp, "wb").write(authority_cert_pem)
        sp = os.path.join(d, "sig.der"); open(sp, "wb").write(bytes.fromhex(sig))
        ip = os.path.join(d, "body"); open(ip, "wb").write(canonical_checkpoint(checkpoint))
        r = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", sp,
                            "-content", ip, "-certfile", cp, "-CAfile", cp, "-purpose", "any",
                            "-out", os.path.join(d, "out")], capture_output=True)
        return r.returncode == 0

def reconcile(quarantined_db, independent_checkpoint, authority_cert_pem=None):
    if authority_cert_pem is None:
        return {"status": "unsigned_checkpoint", "allow": False}
    if not verify_checkpoint_signature(independent_checkpoint, authority_cert_pem):
        return {"status": "checkpoint_signature_invalid", "allow": False}
    conn = sqlite3.connect(quarantined_db)
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM installation_state LIMIT 1").fetchone()
    conn.close()
    if not row:
        return {"status": "no_state", "allow": False}
    computed = checkpoint_digest(row)
    if computed != independent_checkpoint.get("digest"):
        return {"status": "mismatch", "allow": False, "computed": computed,
                "expected": independent_checkpoint.get("digest")}
    if row["witness_generation"] < independent_checkpoint.get("min_generation", 0):
        return {"status": "behind", "allow": False}
    return {"status": "ok", "allow": True, "generation": row["witness_generation"]}
