#!/usr/bin/env python3
"""Witness-aware release verifier: authenticates witness, validates CMS receipt, reconciles local floor."""
import argparse, json, os, subprocess, sys, ssl, urllib.request, hashlib, tempfile, datetime as dt, pathlib, secrets, stat
from urllib.parse import quote, urlsplit, urlunsplit

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "witness"))
from protocol.canonical import CanonicalJsonError, canonical_bytes, canonical_digest, parse_request_json

def run(*args, capture=False):
    return subprocess.run(args, check=True, text=capture, stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.PIPE if capture else subprocess.DEVNULL)

def sha256(data): return hashlib.sha256(data).hexdigest()
def file_hash(path): return sha256(pathlib.Path(path).read_bytes())

def cert_fingerprint(path):
    out = run("openssl", "x509", "-in", str(path), "-noout", "-fingerprint", "-sha256", capture=True).stdout.strip()
    return "sha256:" + out.split("=", 1)[1].replace(":", "").lower()

def load_authorized_config(path, pinned_digest):
    """Load the approved release/witness authorization config only if its pinned hash matches."""
    actual = file_hash(path)
    if not secrets.compare_digest(actual, pinned_digest):
        raise RuntimeError("authorized config digest mismatch")
    try:
        config = parse_request_json(pathlib.Path(path).read_bytes())
    except (OSError, ValueError) as e:
        raise RuntimeError("authorized config unreadable") from e
    if config.get("schema") != "fibermap.witness-authorization.v1":
        raise RuntimeError("authorized config schema invalid")
    required = (
        "installationProfileId", "witnessIdentity", "protocolVersion",
        "releaseManifestSha256", "sourceManifestSha256", "ociManifestSha256",
        "ociConfigSha256", "releaseSequence", "minimumReleaseSequence",
        "trustEpoch", "stateDigest", "witnessGeneration",
        "witnessRootFingerprint",
    )
    for field in required:
        if field not in config:
            raise RuntimeError("authorized config missing:" + field)
        value = config[field]
        if isinstance(value, str) and not value.strip():
            raise RuntimeError("authorized config empty:" + field)
        if value is None:
            raise RuntimeError("authorized config empty:" + field)
    for field in ("releaseSequence", "minimumReleaseSequence", "trustEpoch", "witnessGeneration"):
        if type(config[field]) is not int or config[field] < 0:
            raise RuntimeError("authorized config invalid integer:" + field)
    if config["releaseSequence"] < 1 or config["minimumReleaseSequence"] > config["releaseSequence"]:
        raise RuntimeError("authorized config release sequence invalid")
    return config


def verify_cms(payload, signature, signer_cert, root_cert, output):
    try:
        run("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature),
            "-content", str(payload), "-CAfile", str(root_cert), "-certfile", str(signer_cert),
            "-out", str(output), "-purpose", "any")
    except subprocess.CalledProcessError as e:
        raise RuntimeError("CMS signature or signer chain invalid") from e

def validate_signer_chain(cert, root, crl):
    try:
        run("openssl", "verify", "-CAfile", str(root), "-CRLfile", str(crl), "-crl_check_all", str(cert))
    except subprocess.CalledProcessError as e:
        raise RuntimeError("signer certificate chain invalid or revoked") from e

def parse_time(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)

def crl_times(crl_path):
    try:
        output = run("openssl", "crl", "-in", str(crl_path), "-noout", "-lastupdate", "-nextupdate", capture=True).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise RuntimeError("CRL missing, unreadable or malformed") from e
    values = {}
    for line in output.splitlines():
        key, value = line.split("=", 1)
        values[key] = dt.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    if "lastUpdate" not in values or "nextUpdate" not in values:
        raise RuntimeError("CRL missing lastUpdate/nextUpdate")
    return values["lastUpdate"], values["nextUpdate"]

def validate_crl(crl_path, root_cert, now=None, skew=300, max_age=86400):
    if not os.path.isfile(crl_path) or not os.path.isfile(root_cert):
        raise RuntimeError("mandatory CRL or root certificate missing")
    now = now or dt.datetime.now(dt.timezone.utc)
    last, next_update = crl_times(crl_path)
    if last > now + dt.timedelta(seconds=skew):
        raise RuntimeError("CRL issued in the future beyond allowed clock skew")
    if now > next_update:
        raise RuntimeError("CRL expired; offline verification fails closed")
    if now - last > dt.timedelta(seconds=max_age):
        raise RuntimeError("CRL older than maximum accepted revocation-data age")
    result = subprocess.run(["openssl", "crl", "-in", str(crl_path), "-noout", "-verify", "-CAfile", str(root_cert)],
                            capture_output=True, text=True)
    if result.returncode != 0 or "verify ok" not in (result.stdout + result.stderr).lower():
        raise RuntimeError("CRL signature invalid")


def create_revocation_tls_context(ca_path, crl_bytes, cert_path, key_path):
    """Build the actual HTTPS client context with CRL checking enabled."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with tempfile.NamedTemporaryFile(mode="wb", suffix=".pem", delete=False) as f:
        f.write(pathlib.Path(ca_path).read_bytes())
        f.write(b"\n")
        f.write(crl_bytes)
        trust_path = f.name
    try:
        ctx.load_verify_locations(cafile=trust_path)
    finally:
        os.unlink(trust_path)
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    ctx.load_cert_chain(cert_path, key_path)
    return ctx


def classify_witness_tls_failure(error):
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLCertVerificationError):
        detail = getattr(reason, "verify_message", str(reason))
        if getattr(reason, "verify_code", None) == 23 or "revoked" in str(detail).lower():
            print("witness TLS peer certificate revoked on actual HTTPS connection:", detail)
            sys.exit(13)
        print("witness TLS peer certificate verification failed on actual HTTPS connection:", detail)
        sys.exit(14)
    print("witness connection failed:", error)
    sys.exit(2)


class WitnessRedirectError(RuntimeError):
    pass


class RejectWitnessRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_witness_url(value):
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError("witness URL must be an absolute HTTPS origin")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7f for ch in value) or "\\" in value:
        raise ValueError("witness URL contains whitespace or an invalid separator")
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as e:
        raise ValueError("witness URL authority is malformed") from e
    if parsed.scheme.lower() != "https":
        raise ValueError("witness URL must use HTTPS")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("witness URL must include an authorized hostname")
    if "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("witness URL credentials are forbidden")
    if "%" in parsed.netloc:
        raise ValueError("percent-encoded witness authority is unsupported")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("witness URL must not contain path, query or fragment components")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("witness URL port is outside the valid range")
    if parsed.netloc.endswith(":"):
        raise ValueError("empty witness URL port is unsupported")
    return urlunsplit(("https", parsed.netloc, "", "", ""))


def witness_urlopen(request, context, timeout):
    opener = urllib.request.build_opener(
        RejectWitnessRedirects(),
        urllib.request.HTTPSHandler(context=context),
    )
    try:
        return opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            raise WitnessRedirectError("HTTP redirect refused (status %d)" % e.code) from e
        raise


RECEIPT_SCHEMA = "fibermap.security-state-witness.v1"
BINDING_FIELDS = (
    "requestId", "requestNonce", "installationProfileId", "witnessIdentity",
    "releaseManifestSha256", "sourceManifestSha256", "ociManifestSha256",
    "ociConfigSha256", "requestDigestSha256", "protocolVersion", "trustEpoch",
    "witnessGeneration", "stateDigest", "releaseSequence", "witnessSequence",
    "minimumReleaseSequence", "witnessRootFingerprint", "signerCertificateFingerprint",
)


class BindingReject(Exception):
    pass


def validate_receipt_bindings(receipt, expected):
    """Strictly compare every authenticated binding field against the current request context.

    `receipt` is the CMS-authenticated body dict. `expected` supplies the authoritative
    values from the live admission request. Any missing field or mismatch rejects.
    Returns True on full match; raises BindingReject with the field name otherwise.
    """
    if not isinstance(receipt, dict) or not isinstance(expected, dict):
        raise BindingReject("receipt_or_expected_not_object")
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise BindingReject("schema")
    for field in BINDING_FIELDS:
        if field not in receipt:
            raise BindingReject("missing:" + field)
        if field not in expected:
            raise BindingReject("expected_missing:" + field)
        actual = receipt[field]
        want = expected[field]
        if isinstance(actual, bool) or isinstance(want, bool) or not isinstance(actual, (str, int)):
            raise BindingReject("invalid_type:" + field)
        if isinstance(actual, int) != isinstance(want, int):
            raise BindingReject("invalid_type:" + field)
        if isinstance(actual, str):
            if not actual.strip() or not str(want).strip():
                raise BindingReject("empty:" + field)
            if not secrets.compare_digest(actual.encode("utf-8"), str(want).encode("utf-8")):
                raise BindingReject(field)
        else:
            if actual != want:
                raise BindingReject(field)
    now = dt.datetime.now(dt.timezone.utc)
    issued = parse_time(receipt["issuedAt"])
    expires = parse_time(receipt["expiresAt"])
    if now < issued or now >= expires:
        raise BindingReject("receipt_not_currently_valid")
    return True


class ContinuityReject(Exception):
    pass


def validate_replay_and_continuity(receipt, floor):
    """Validate replay protection and monotonic continuity against the local security floor.

    `floor` is the last committed local floor dict, or None for a first admission.
    Returns {"retry": True, "receipt": floor["witnessReceipt"]} for an identical retry,
    otherwise {"retry": False}. Raises ContinuityReject on any replay/rollback/inconsistency.
    """
    if not isinstance(receipt, dict):
        raise ContinuityReject("receipt_not_object")
    seq = receipt.get("witnessSequence")
    gen = receipt.get("witnessGeneration")
    epoch = receipt.get("trustEpoch")
    relseq = receipt.get("releaseSequence")
    if type(seq) is not int or type(gen) is not int or type(epoch) is not int or type(relseq) is not int:
        raise ContinuityReject("invalid_numeric_binding")

    if floor is None:
        if seq < 1:
            raise ContinuityReject("initial_witness_sequence_invalid")
        if receipt.get("previousWitnessReceiptSha256", "") not in ("", None):
            raise ContinuityReject("initial_previous_receipt_not_empty")
        return {"retry": False}

    if not isinstance(floor, dict):
        raise ContinuityReject("floor_not_object")
    if floor.get("quarantined"):
        raise ContinuityReject("floor_quarantined")
    if floor.get("profileId") != receipt.get("installationProfileId"):
        raise ContinuityReject("profile_mismatch")

    last_rid = floor.get("requestId")
    last_nonce = floor.get("requestNonce")
    last_rdigest = floor.get("requestDigestSha256")
    if last_rid == receipt.get("requestId"):
        if (last_nonce == receipt.get("requestNonce")
                and last_rdigest == receipt.get("requestDigestSha256")
                and floor.get("witnessReceiptSha256") == canonical_digest(receipt)):
            return {"retry": True, "receipt": floor.get("witnessReceipt")}
        raise ContinuityReject("request_id_reuse")
    if last_nonce == receipt.get("requestNonce"):
        raise ContinuityReject("nonce_reuse")
    if seq <= int(floor.get("witnessSequence", 0)):
        raise ContinuityReject("witness_sequence_rollback")
    if receipt.get("previousWitnessReceiptSha256") != floor.get("witnessReceiptSha256"):
        raise ContinuityReject("previous_receipt_mismatch")
    if gen < int(floor.get("witnessGeneration", 0)):
        raise ContinuityReject("witness_generation_rollback")
    if epoch != int(floor.get("trustEpoch", -1)):
        raise ContinuityReject("trust_epoch_mismatch")
    minseq = int(floor.get("minimumReleaseSequence", 0))
    if relseq < minseq:
        raise ContinuityReject("release_below_minimum")
    floor_relseq = floor.get("releaseSequence")
    if floor_relseq is not None and relseq < int(floor_relseq):
        raise ContinuityReject("release_sequence_rollback")
    if floor_relseq is not None and relseq == int(floor_relseq):
        if floor.get("releaseManifestSha256") != receipt.get("releaseManifestSha256"):
            raise ContinuityReject("release_sequence_conflict")
    return {"retry": False}


class FloorReject(Exception):
    pass


def load_local_floor(path):
    """Read and validate the protected local floor. Corrupt/invalid state raises FloorReject."""
    p = pathlib.Path(path)
    if not p.exists():
        return None
    try:
        doc = json.loads(p.read_bytes())
    except (OSError, ValueError) as e:
        raise FloorReject("floor_corrupt") from e
    if not isinstance(doc, dict):
        raise FloorReject("floor_corrupt")
    if doc.get("schema") != "fibermap.witness-floor.v1":
        raise FloorReject("floor_schema_invalid")
    if doc.get("quarantined"):
        raise FloorReject("floor_quarantined")
    return doc


def quarantine_floor(path):
    """Mark the local floor quarantined without resetting security state.

    If the existing floor is corrupt, preserve its raw bytes as evidence so the
    previous high-water state is never silently replaced with a zero/default floor.
    """
    p = pathlib.Path(path)
    raw = p.read_bytes() if p.exists() else b""
    try:
        doc = json.loads(raw) if raw else {}
        if not isinstance(doc, dict):
            raise ValueError()
    except (OSError, ValueError):
        doc = {"corruptRaw": raw.hex(), "corruptRawSha256": sha256(raw)}
    doc["quarantined"] = True
    doc["schema"] = "fibermap.witness-floor.v1"
    atomic_write(p.parent, p.name, (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode())


def atomic_write(directory, name, data, mode=0o600):
    directory = pathlib.Path(directory)
    fd, tmp = tempfile.mkstemp(prefix="." + name + ".", dir=str(directory))
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, directory / name)
        dfd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except Exception:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def reconcile_local_floor(path, receipt, expected, injected_failure=None):
    """Reconcile a validated receipt into the protected local floor, atomically.

    Returns the committed floor dict. `injected_failure` supports deterministic tests:
      'path_unavailable', 'write_failure', 'replace_failure', 'after_commit_before_ack'.
    No successful admission is returned before durable reconciliation.
    """
    p = pathlib.Path(path)
    if injected_failure == "path_unavailable" or not p.parent.exists():
        raise FloorReject("state_path_unavailable")
    if p.is_symlink() or p.parent.is_symlink():
        raise FloorReject("unsafe_floor_path")
    parent_mode = stat.S_IMODE(p.parent.stat().st_mode)
    if parent_mode & 0o022:
        raise FloorReject("unsafe_floor_directory")
    if p.exists():
        if p.is_symlink() or stat.S_IMODE(p.stat().st_mode) & 0o077:
            raise FloorReject("unsafe_floor_permissions")
    floor = load_local_floor(path)
    decision = validate_replay_and_continuity(receipt, floor)
    if decision["retry"]:
        return floor
    new_floor = {
        "schema": "fibermap.witness-floor.v1",
        "profileId": receipt["installationProfileId"],
        "requestId": receipt["requestId"],
        "requestNonce": receipt["requestNonce"],
        "requestDigestSha256": receipt.get("requestDigestSha256", ""),
        "witnessSequence": receipt["witnessSequence"],
        "witnessGeneration": receipt["witnessGeneration"],
        "witnessReceiptSha256": canonical_digest(receipt),
        "witnessReceipt": receipt,
        "trustEpoch": receipt["trustEpoch"],
        "minimumReleaseSequence": receipt.get("minimumReleaseSequence", receipt["releaseSequence"]),
        "releaseSequence": receipt["releaseSequence"],
        "releaseManifestSha256": receipt.get("releaseManifestSha256", ""),
        "quarantined": False,
    }
    payload = (json.dumps(new_floor, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if injected_failure == "write_failure":
        raise FloorReject("atomic_write_failed")
    if injected_failure == "replace_failure":
        fd, tmp = tempfile.mkstemp(prefix=".floor.", dir=str(p.parent))
        os.close(fd)
        os.unlink(tmp)
        raise FloorReject("atomic_replace_failed")
    atomic_write(p.parent, p.name, payload)
    if injected_failure == "after_commit_before_ack":
        raise FloorReject("durable_commit_ack_lost")
    return new_floor


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--witness-url", required=True)
    ap.add_argument("--witness-cert", required=True)
    ap.add_argument("--witness-key", required=True)
    ap.add_argument("--witness-ca", required=True)
    ap.add_argument("--profile", required=True)
    ap.add_argument("--release-manifest", required=True)
    ap.add_argument("--source-manifest", required=True)
    ap.add_argument("--oci-manifest", required=True)
    ap.add_argument("--authorized-config", required=True,
                    help="authenticated release/witness authorization JSON")
    ap.add_argument("--authorized-config-digest", required=True,
                    help="pinned SHA-256 of the authenticated authorization JSON")
    ap.add_argument("--offline-verifier", default=os.path.join(os.path.dirname(__file__), "offline-release-verifier.py"))
    ap.add_argument("--witness-root-cert", required=True, help="PEM: trusted witness root CA")
    ap.add_argument("--witness-signer-cert", required=True, help="PEM: authorized witness receipt signer cert")
    ap.add_argument("--witness-root-fp", required=True, help="pinned root fingerprint")
    ap.add_argument("--witness-crl", required=True, help="PEM: mandatory fresh CRL for witness/TLS and signer revocation")
    ap.add_argument("--crl-max-age", type=int, default=86400, help="maximum accepted CRL age in seconds")
    ap.add_argument("--floor-path", required=True,
                    help="protected verifier-local floor for continuity + atomic reconciliation (REQUIRED: no local-only fallback)")
    ap.add_argument("--rest", nargs=argparse.REMAINDER, default=[])
    args = ap.parse_args()

    try:
        witness_origin = normalize_witness_url(args.witness_url)
    except ValueError as e:
        print("witness URL rejected:", e)
        sys.exit(15)

    # trusted authorization: pinned config plus independent root-pin comparison
    try:
        auth = load_authorized_config(args.authorized_config, args.authorized_config_digest)
        loaded_root_fp = cert_fingerprint(args.witness_root_cert)
        if not secrets.compare_digest(loaded_root_fp, args.witness_root_fp):
            raise RuntimeError("configured witness-root pin does not match loaded root certificate")
        if not secrets.compare_digest(loaded_root_fp, auth["witnessRootFingerprint"]):
            raise RuntimeError("authorized config witness-root pin mismatch")
        if auth["installationProfileId"] != args.profile:
            raise RuntimeError("authorized config profile mismatch")
        for arg_field, cfg_field in (("release_manifest", "releaseManifestSha256"),
                                     ("source_manifest", "sourceManifestSha256"),
                                     ("oci_manifest", "ociManifestSha256")):
            if getattr(args, arg_field) != auth[cfg_field]:
                raise RuntimeError("authorized config identity mismatch:" + cfg_field)
    except RuntimeError as e:
        print("authorization check failed:", e)
        sys.exit(12)

    # mandatory revocation-data verification, before any acceptance decision
    try:
        if not os.path.isfile(args.witness_crl):
            raise RuntimeError("mandatory CRL file missing")
        crl_bytes = pathlib.Path(args.witness_crl).read_bytes()
        with tempfile.NamedTemporaryFile(mode="wb", suffix=".crl") as crl_snapshot:
            crl_snapshot.write(crl_bytes)
            crl_snapshot.flush()
            validate_crl(crl_snapshot.name, args.witness_root_cert, max_age=args.crl_max_age)
            validate_signer_chain(args.witness_signer_cert, args.witness_root_cert, crl_snapshot.name)
            tls_ctx = create_revocation_tls_context(args.witness_ca, crl_bytes,
                                                    args.witness_cert, args.witness_key)
    except (RuntimeError, OSError, ssl.SSLError) as e:
        print("revocation check failed:", e)
        sys.exit(10)

    # 1. existing offline checks
    cmd = [sys.executable, args.offline_verifier] + args.rest
    r = subprocess.run(cmd)
    if r.returncode != 0:
        print("offline verifier failed")
        sys.exit(r.returncode)

    # 2. witness admission
    try:
        import uuid
        ctx = tls_ctx
        req = {
            "request_id": str(uuid.uuid4()),
            "nonce": os.urandom(32).hex(),
            "expected_generation": 0,
            "expected_state_digest": "",
            "release_manifest_digest": args.release_manifest,
            "source_manifest_digest": args.source_manifest,
            "oci_manifest_digest": args.oci_manifest,
            "oci_config_digest": auth["ociConfigSha256"],
            "witness_identity": auth["witnessIdentity"],
            "protocol_version": auth["protocolVersion"],
            "trust_epoch": 0,
        }
        # get checkpoint first
        profile_path = quote(args.profile, safe="")
        cp_req = urllib.request.Request(witness_origin + "/checkpoint/" + profile_path)
        with witness_urlopen(cp_req, context=ctx, timeout=10) as r:
            cp = parse_request_json(r.read())
        req["expected_generation"] = cp["witness_generation"]
        req["expected_state_digest"] = cp["current_state_digest"]
        req["trust_epoch"] = cp["trust_epoch"]
        try:
            if (auth["trustEpoch"] != cp["trust_epoch"]
                    or auth["witnessGeneration"] != cp["witness_generation"]
                    or auth["stateDigest"] != cp["current_state_digest"]):
                raise RuntimeError("authorized config does not match authoritative checkpoint")
            if auth["releaseSequence"] != cp["highest_accepted_release_sequence"] + 1:
                raise RuntimeError("authorized config release sequence is not the next admission")
            if auth["minimumReleaseSequence"] != cp["minimum_release_sequence"]:
                raise RuntimeError("authorized config minimum release sequence mismatch")
        except RuntimeError as e:
            print("authorization check failed:", e)
            sys.exit(12)

        data = canonical_bytes(req)
        adv_req = urllib.request.Request(witness_origin + "/advance/" + profile_path, data=data, headers={"Content-Type":"application/json"})
        with witness_urlopen(adv_req, context=ctx, timeout=10) as r:
            res = parse_request_json(r.read())
    except WitnessRedirectError as e:
        print("witness redirect rejected:", e)
        sys.exit(15)
    except urllib.error.URLError as e:
        classify_witness_tls_failure(e)
    except ssl.SSLCertVerificationError as e:
        classify_witness_tls_failure(e)
    except Exception as e:
        print("witness advance failed:", e)
        sys.exit(2)
    if res.get("status") != "committed":
        print("witness did not commit:", res)
        sys.exit(3)

    # 3. validate CMS receipt
    try:
        body = parse_request_json(res["receipt_body"].encode("utf-8"))
    except CanonicalJsonError as e:
        print("receipt JSON rejected:", e)
        sys.exit(4)
    receipt_digest = res["receipt_digest"]
    receipt_sig = res["receipt_signature"]
    unsigned_body = {k: v for k, v in body.items() if k != "receiptSha256"}
    if body.get("receiptSha256") != canonical_digest(unsigned_body):
        print("receipt self-digest mismatch")
        sys.exit(4)
    if receipt_digest != canonical_digest(body):
        print("receipt digest mismatch")
        sys.exit(4)

    # write temp files for openssl
    with tempfile.NamedTemporaryFile(mode='wb', suffix='.json', delete=False) as f:
        f.write(canonical_bytes(body))
        receipt_path = f.name
    with tempfile.NamedTemporaryFile(mode='wb', suffix='.der', delete=False) as f:
        f.write(bytes.fromhex(receipt_sig))
        sig_path = f.name
    with tempfile.NamedTemporaryFile(mode='wb', suffix='.json', delete=False) as f:
        f.write(b'')
        out_path = f.name
    try:
        verify_cms(receipt_path, sig_path, args.witness_signer_cert, args.witness_root_cert, out_path)
    except RuntimeError as e:
        print("CMS verification failed:", e)
        sys.exit(5)

    # strict exact-binding validation of the authenticated receipt
    expected = {
        "requestId": req["request_id"],
        "requestNonce": req["nonce"],
        "installationProfileId": auth["installationProfileId"],
        "witnessIdentity": auth["witnessIdentity"],
        "releaseManifestSha256": auth["releaseManifestSha256"],
        "sourceManifestSha256": auth["sourceManifestSha256"],
        "ociManifestSha256": auth["ociManifestSha256"],
        "ociConfigSha256": auth["ociConfigSha256"],
        "requestDigestSha256": canonical_digest(req),
        "protocolVersion": auth["protocolVersion"],
        "trustEpoch": req["trust_epoch"],
        "witnessGeneration": cp["witness_generation"] + 1,
        "stateDigest": req["expected_state_digest"],
        "releaseSequence": auth["releaseSequence"],
        "witnessSequence": cp["highest_accepted_release_sequence"] + 1,
        "minimumReleaseSequence": auth["minimumReleaseSequence"],
        "witnessRootFingerprint": loaded_root_fp,
        "signerCertificateFingerprint": cert_fingerprint(args.witness_signer_cert),
    }
    try:
        validate_receipt_bindings(body, expected)
    except BindingReject as e:
        print("receipt binding mismatch:", e)
        sys.exit(6)

    # 5. replay/continuity + atomic local-floor reconciliation (fail-closed)
    if args.floor_path:
        try:
            reconcile_local_floor(args.floor_path, body, expected)
        except FloorReject as e:
            print("local floor reconciliation failed:", e)
            sys.exit(11)

    print("witness admission committed; receipt", receipt_digest, "verified")
    sys.exit(0)

if __name__ == "__main__":
    main()
