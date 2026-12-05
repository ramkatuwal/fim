import sqlite3, os, json, hashlib, datetime

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")

def now_utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def connect(db_path):
    conn = sqlite3.connect(db_path, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn

def init_schema(conn):
    with open(SCHEMA_PATH) as f:
        conn.executescript(f.read())
    cols = {r[1] for r in conn.execute("PRAGMA table_info(recovery_authorization)").fetchall()}
    if "token_body" not in cols:
        conn.execute("ALTER TABLE recovery_authorization ADD COLUMN token_body TEXT NOT NULL DEFAULT ''")
    state_cols = {r[1] for r in conn.execute("PRAGMA table_info(installation_state)").fetchall()}
    if "last_receipt_digest" not in state_cols:
        conn.execute("ALTER TABLE installation_state ADD COLUMN last_receipt_digest TEXT NOT NULL DEFAULT ''")
    conn.execute("INSERT OR IGNORE INTO schema_version(version, applied_at) VALUES (1, ?)", (now_utc(),))
    conn.execute("INSERT OR IGNORE INTO schema_version(version, applied_at) VALUES (2, ?)", (now_utc(),))
    conn.execute("INSERT OR IGNORE INTO schema_version(version, applied_at) VALUES (3, ?)", (now_utc(),))

def integrity_check(conn):
    rows = conn.execute("PRAGMA integrity_check").fetchall()
    return all(r[0] == "ok" for r in rows)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()
