import json

CERT_ROLES = {"release-verifier", "state-operator", "recovery-approver", "audit-reader"}
CERT_STATUSES = {"active", "revoked", "suspended"}


class CertAuthorizationError(Exception):
    pass


def normalize_cert_record(fp, record):
    """Validate and normalize a certificate authorization record.

    Record fields:
      role: one of CERT_ROLES
      profile_scope: non-empty list of unique, non-empty profile ids
      status: one of CERT_STATUSES
    """
    if not isinstance(record, dict):
        raise CertAuthorizationError("cert_record_not_object:" + str(fp))
    role = record.get("role")
    profile_scope = record.get("profile_scope")
    status = record.get("status")
    if role not in CERT_ROLES:
        raise CertAuthorizationError("invalid_cert_role:" + str(fp))
    if not isinstance(profile_scope, list) or not profile_scope:
        raise CertAuthorizationError("invalid_cert_profile_scope:" + str(fp))
    seen = set()
    for p in profile_scope:
        if not isinstance(p, str) or not p.strip():
            raise CertAuthorizationError("invalid_cert_profile_entry:" + str(fp))
        if p in seen:
            raise CertAuthorizationError("duplicate_cert_profile_entry:" + str(fp) + ":" + p)
        seen.add(p)
    if status not in CERT_STATUSES:
        raise CertAuthorizationError("invalid_cert_status:" + str(fp))
    return {
        "fingerprint": fp,
        "role": role,
        "profile_scope": sorted(seen),
        "status": status,
    }


def load_cert_authorizations(path):
    """Load cert authorization records from JSON, keyed by fingerprint."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise CertAuthorizationError("cannot_read_cert_authorizations:" + str(e))
    if not isinstance(raw, dict):
        raise CertAuthorizationError("cert_authorizations_not_object")
    authorizations = {}
    for fp, record in raw.items():
        if not isinstance(fp, str) or not fp.strip():
            raise CertAuthorizationError("invalid_cert_fingerprint_key")
        authorizations[fp.strip()] = normalize_cert_record(fp.strip(), record)
    return authorizations
