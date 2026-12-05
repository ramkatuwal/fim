import os, json, hashlib, sqlite3, datetime, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def derive_key(passphrase, salt):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=b"fibermap-witness-backup").derive(passphrase.encode())

def create_backup(db_path, out_path, passphrase, checkpoint_digest, witness_seq):
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = derive_key(passphrase, salt)
    # read db bytes
    with open(db_path, "rb") as f:
        db_bytes = f.read()
    # also include wal if present
    wal = db_path + "-wal"
    if os.path.exists(wal):
        with open(wal, "rb") as f:
            db_bytes += f.read()
    manifest = {
        "schema_version": 1,
        "checkpoint_digest": checkpoint_digest,
        "witness_sequence": witness_seq,
        "db_sha256": hashlib.sha256(db_bytes).hexdigest(),
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    aad = manifest_bytes
    ct = AESGCM(key).encrypt(nonce, db_bytes, aad)
    blob = salt + nonce + len(manifest_bytes).to_bytes(4, "big") + manifest_bytes + ct
    with open(out_path, "wb") as f:
        f.write(blob)
    # no plaintext fallback
    os.chmod(out_path, 0o600)
    return manifest

def verify_backup(path, passphrase):
    with open(path, "rb") as f:
        blob = f.read()
    salt = blob[:16]
    nonce = blob[16:28]
    mlen = int.from_bytes(blob[28:32], "big")
    manifest_bytes = blob[32:32+mlen]
    ct = blob[32+mlen:]
    key = derive_key(passphrase, salt)
    manifest = json.loads(manifest_bytes)
    pt = AESGCM(key).decrypt(nonce, ct, manifest_bytes)  # raises on tamper
    if hashlib.sha256(pt).hexdigest() != manifest["db_sha256"]:
        raise ValueError("db_hash_mismatch")
    return manifest, pt

def restore_quarantine(backup_path, passphrase, quarantine_dir):
    os.makedirs(quarantine_dir, exist_ok=True)
    manifest, pt = verify_backup(backup_path, passphrase)
    out = os.path.join(quarantine_dir, "restored.db")
    with open(out, "wb") as f:
        f.write(pt)
    os.chmod(out, 0o600)
    return manifest, out
