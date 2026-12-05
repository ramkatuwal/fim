import hashlib, json, datetime

def append_event(conn, profile_id, actor_fp, request_id, action, result, detail=None):
    last = conn.execute("SELECT event_digest FROM audit_event WHERE profile_id IS ? ORDER BY event_id DESC LIMIT 1", (profile_id,)).fetchone()
    prev = last["event_digest"] if last else None
    payload = {"prev": prev, "profile": profile_id, "actor": actor_fp, "request": request_id,
               "action": action, "result": result, "detail": detail, "ts": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    conn.execute(
        "INSERT INTO audit_event(profile_id, previous_hash, event_digest, actor_fingerprint, request_id, action, result, detail, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (profile_id, prev, digest, actor_fp, request_id, action, result, json.dumps(detail) if detail else None,
         datetime.datetime.now(datetime.timezone.utc).isoformat()))
    return digest
