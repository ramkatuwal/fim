#!/usr/bin/env python3
"""Offline FiberMap release verifier; cryptographic operations use OpenSSL CMS/X.509."""

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile


class Reject(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, capture=False):
    return subprocess.run(args, check=True, text=capture, stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.PIPE if capture else subprocess.DEVNULL)


def read_json(path):
    try:
        return json.loads(pathlib.Path(path).read_bytes())
    except (OSError, ValueError) as e:
        raise Reject(f"cannot read JSON {path}: {e}") from e


def parse_time(value):
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except (ValueError, AttributeError) as e:
        raise Reject(f"invalid UTC timestamp: {value!r}") from e


def utc_now():
    return dt.datetime.now(dt.timezone.utc)


def file_hash(path):
    return sha256(pathlib.Path(path).read_bytes())


def cert_fingerprint(path):
    out = run("openssl", "x509", "-in", str(path), "-noout", "-fingerprint", "-sha256", capture=True).stdout.strip()
    return "sha256:" + out.split("=", 1)[1].replace(":", "").lower()


def check_protected_dir(path, create=False):
    p = pathlib.Path(path)
    if create:
        p.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(p, 0o700)
    try:
        st = p.lstat()
    except OSError as e:
        raise Reject(f"protected state directory unavailable: {e}") from e
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise Reject("protected state path is not a real directory")
    if st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o077:
        raise Reject("protected state directory must be root-owned mode 0700 or stricter")
    if os.geteuid() != 0:
        raise Reject("verifier must run as root to access protected anti-rollback state")
    return p


def atomic_write(directory, name, data, mode=0o600):
    fd, temp_name = tempfile.mkstemp(prefix=f".{name}.", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp_name, directory / name)
        dfd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except Exception:
        try:
            os.unlink(temp_name)
        except FileNotFoundError:
            pass
        raise


def verify_cms(payload, signature, signer_cert, root_cert, output):
    try:
        run("openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(signature),
            "-content", str(payload), "-CAfile", str(root_cert), "-certfile", str(signer_cert),
            "-out", str(output), "-purpose", "any")
    except subprocess.CalledProcessError as e:
        raise Reject("CMS signature or signer chain invalid") from e


def validate_signer_chain(cert, root, crl):
    try:
        run("openssl", "verify", "-CAfile", str(root), "-CRLfile", str(crl), "-crl_check_all", str(cert))
    except subprocess.CalledProcessError as e:
        raise Reject("signer certificate chain invalid or revoked") from e


def crl_times(crl_path):
    output = run("openssl", "crl", "-in", str(crl_path), "-noout", "-lastupdate", "-nextupdate", capture=True).stdout
    values = {}
    for line in output.splitlines():
        key, value = line.split("=", 1)
        values[key] = dt.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    if "lastUpdate" not in values or "nextUpdate" not in values:
        raise Reject("CRL missing lastUpdate/nextUpdate")
    return values["lastUpdate"], values["nextUpdate"]


def validate_crl(crl_path, root_cert, policy, now=None):
    now = now or utc_now()
    last, next_update = crl_times(crl_path)
    skew = dt.timedelta(seconds=int(policy["allowedClockSkewSeconds"]))
    max_age = dt.timedelta(seconds=int(policy["maxRevocationAgeSeconds"]))
    if last > now + skew:
        raise Reject("CRL issued in the future beyond allowed clock skew")
    if now > next_update:
        raise Reject("CRL expired; offline verification fails closed")
    if now - last > max_age:
        raise Reject("CRL older than maximum accepted revocation-data age")
    try:
        run("openssl", "crl", "-in", str(crl_path), "-noout", "-verify", "-CAfile", str(root_cert))
    except subprocess.CalledProcessError as e:
        raise Reject("CRL signature invalid") from e


def validate_metadata(doc, now=None, allowed_clock_skew_seconds=300):
    now = now or utc_now()
    if doc.get("schema") != "fibermap.release-manifest.v2":
        raise Reject("unsupported release-manifest schema")
    rel = doc.get("release", {})
    issued, expires = parse_time(rel.get("issuedAt")), parse_time(rel.get("expiresAt"))
    skew = dt.timedelta(seconds=int(allowed_clock_skew_seconds))
    if issued > now + skew:
        raise Reject("release manifest issued in the future")
    if now >= expires or expires <= issued:
        raise Reject("release metadata expired or has invalid interval")
    if expires - issued > dt.timedelta(days=365):
        raise Reject("release validity exceeds one year")
    if type(rel.get("sequence")) is not int or rel["sequence"] < 1:
        raise Reject("release sequence missing or invalid")
    if not isinstance(rel.get("artifacts"), dict) or not rel["artifacts"]:
        raise Reject("release artifact digest inventory missing")
    return rel


def load_floor(directory):
    path = directory / "security-floor.json"
    if not path.exists():
        return None
    if path.is_symlink() or path.stat().st_uid != 0 or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise Reject("security floor ownership/mode invalid")
    return read_json(path)


def secure_state_file(path):
    p = pathlib.Path(path)
    try:
        st = p.lstat()
    except OSError as e:
        raise Reject(f"protected state file unavailable: {p.name}: {e}") from e
    if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o077:
        raise Reject(f"protected state file ownership/mode invalid: {p.name}")
    return p


def write_floor(directory, floor):
    atomic_write(directory, "security-floor.json", (json.dumps(floor, sort_keys=True, separators=(",", ":")) + "\n").encode())


def check_clock_floor(floor, skew_seconds, now=None):
    now = now or utc_now()
    last = floor.get("lastTrustedUtc")
    if last and now + dt.timedelta(seconds=int(skew_seconds)) < parse_time(last):
        raise Reject("system clock rollback exceeds signed skew allowance")
    return now


STATE_FILES = ("trust-state.json", "trust-state.cms", "root.pem", "signer.pem", "state-signing-root.pem", "state-signer.pem")


def snapshot_committed_state(directory, floor):
    history = directory / "history"
    history.mkdir(mode=0o700, exist_ok=True)
    os.chmod(history, 0o700)
    generation = history / f"{int(floor['trustStateSequence']):020d}-{floor['trustStateSha256']}"
    generation.mkdir(mode=0o700, exist_ok=True)
    os.chmod(generation, 0o700)
    for name in STATE_FILES:
        atomic_write(generation, name, (directory / name).read_bytes())


def recover_committed_state(directory, floor):
    current = directory / "trust-state.json"
    if current.exists() and not current.is_symlink() and sha256(current.read_bytes()) == floor["trustStateSha256"]:
        return
    history = directory / "history"
    if not history.is_dir() or history.is_symlink():
        raise Reject("current state differs from security floor and no protected recovery generation exists")
    history_stat = history.lstat()
    if history_stat.st_uid != 0 or stat.S_IMODE(history_stat.st_mode) & 0o077:
        raise Reject("protected trust-state history ownership/mode invalid")
    for generation in sorted(history.iterdir(), reverse=True):
        state_file = generation / "trust-state.json"
        if generation.is_symlink() or not generation.is_dir() or generation.stat().st_uid != 0 or stat.S_IMODE(generation.stat().st_mode) & 0o077 or not state_file.is_file() or state_file.is_symlink():
            continue
        if sha256(state_file.read_bytes()) != floor["trustStateSha256"]:
            continue
        for name in STATE_FILES:
            secure_state_file(generation / name)
            atomic_write(directory, name, (generation / name).read_bytes())
        print(f"RECOVERY: restored committed trust state sequence {floor['trustStateSequence']} from protected local history", file=sys.stderr)
        return
    raise Reject("current trust state differs from security floor; matching committed generation unavailable")


def cms_verify_to_temp(payload, signature, signer_cert, root_cert, directory):
    fd, path = tempfile.mkstemp(prefix="verified-", dir=directory)
    os.close(fd)
    try:
        verify_cms(payload, signature, signer_cert, root_cert, path)
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


def bootstrap(args):
    directory = check_protected_dir(args.state_dir, create=True)
    with open(directory / ".lock", "a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        floor = load_floor(directory)
        if floor is not None:
            raise Reject("bootstrap refused: protected trust state already exists")
        state_bytes = pathlib.Path(args.trust_state).read_bytes()
        state = json.loads(state_bytes)
        if state.get("schema") != "fibermap.trust-state.v1" or type(state.get("sequence")) is not int or state["sequence"] != 1:
            raise Reject("bootstrap requires trust-state.v1 sequence 1")
        if cert_fingerprint(args.root_cert) != state.get("rootFingerprint"):
            raise Reject("bootstrap root fingerprint mismatch")
        if state.get("signingRootFingerprint") != state.get("rootFingerprint"):
            raise Reject("bootstrap state must be signed by its pinned bootstrap root")
        if cert_fingerprint(args.signer_cert) != state.get("signingCertificateFingerprint") or state.get("signerKeyId") != state.get("signingKeyId"):
            raise Reject("bootstrap signing certificate/key ID mismatch")
        cms_verify_to_temp(args.trust_state, args.signature, args.signer_cert, args.root_cert, directory)
        validate_state_time(state)
        validate_crl(args.crl, args.root_cert, state)
        validate_signer_chain(args.signer_cert, args.root_cert, args.crl)
        floor = {
            "schema": "fibermap.local-security-floor.v1",
            "trustStateSequence": 1,
            "trustStateSha256": sha256(state_bytes),
            "minimumAcceptedReleaseSequence": int(state["minimumAcceptedReleaseSequence"]),
            "highestAcceptedReleaseSequence": 0,
            "highestAcceptedReleaseSha256": None,
            "rootFingerprint": state["rootFingerprint"],
            "lastTrustedUtc": utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        }
        atomic_write(directory, "trust-state.json", state_bytes)
        atomic_write(directory, "trust-state.cms", pathlib.Path(args.signature).read_bytes())
        atomic_write(directory, "root.pem", pathlib.Path(args.root_cert).read_bytes())
        atomic_write(directory, "signer.pem", pathlib.Path(args.signer_cert).read_bytes())
        atomic_write(directory, "state-signing-root.pem", pathlib.Path(args.root_cert).read_bytes())
        atomic_write(directory, "state-signer.pem", pathlib.Path(args.signer_cert).read_bytes())
        write_floor(directory, floor)
        snapshot_committed_state(directory, floor)
        print("BOOTSTRAP PASS: state persisted in root-owned protected directory")


def validate_state_time(state, now=None):
    now = now or utc_now()
    if type(state.get("sequence")) is not int or state["sequence"] < 1:
        raise Reject("trust-state sequence must be a positive integer")
    if type(state.get("minimumAcceptedReleaseSequence")) is not int or state["minimumAcceptedReleaseSequence"] < 1:
        raise Reject("minimum accepted release sequence must be a positive integer")
    if type(state.get("maxRevocationAgeSeconds")) is not int or type(state.get("allowedClockSkewSeconds")) is not int:
        raise Reject("revocation freshness and clock skew policy must be signed integer seconds")
    issued = parse_time(state.get("issuedAt"))
    expires = parse_time(state.get("expiresAt"))
    skew = dt.timedelta(seconds=int(state.get("allowedClockSkewSeconds", -1)))
    if skew < dt.timedelta(0):
        raise Reject("trust-state clock-skew policy must be nonnegative")
    if issued > now + skew or now >= expires:
        raise Reject("trust state is future-issued or expired")
    if expires <= issued:
        raise Reject("trust-state validity interval invalid")
    max_age = int(state.get("maxRevocationAgeSeconds", 0))
    if max_age <= 0:
        raise Reject("signed trust state must specify a positive maximum revocation-data age")


def install_update(args):
    directory = check_protected_dir(args.state_dir)
    with open(directory / ".lock", "a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        floor = load_floor(directory)
        if floor is None:
            raise Reject("trust update refused: bootstrap state absent")
        recover_committed_state(directory, floor)
        for filename in ("trust-state.json", "trust-state.cms", "root.pem", "signer.pem", "state-signer.pem", "state-signing-root.pem", "security-floor.json"):
            secure_state_file(directory / filename)
        old_state_bytes = (directory / "trust-state.json").read_bytes()
        if sha256(old_state_bytes) != floor["trustStateSha256"]:
            raise Reject("current trust-state does not match protected floor")
        old_state = json.loads(old_state_bytes)
        if int(old_state["sequence"]) != int(floor["trustStateSequence"]) or old_state["rootFingerprint"] != floor["rootFingerprint"]:
            raise Reject("current trust-state identity differs from protected floor")
        cms_verify_to_temp(directory / "trust-state.json", directory / "trust-state.cms", directory / "state-signer.pem", directory / "state-signing-root.pem", directory)
        if cert_fingerprint(directory / "root.pem") != old_state["rootFingerprint"]:
            raise Reject("current trust root differs from protected trust state")
        now = check_clock_floor(floor, old_state["allowedClockSkewSeconds"])
        if not args.root_recovery:
            validate_state_time(old_state)
            validate_crl(args.current_crl, directory / "root.pem", old_state)
            validate_signer_chain(directory / "signer.pem", directory / "root.pem", args.current_crl)
        update_bytes = pathlib.Path(args.trust_state).read_bytes()
        update = json.loads(update_bytes)
        if type(update.get("sequence")) is not int or update["sequence"] <= int(floor["trustStateSequence"]):
            raise Reject("stale/replayed trust-state sequence")
        if update.get("previousStateSha256") != floor["trustStateSha256"]:
            raise Reject("trust-state update does not extend current authenticated state")
        if type(update.get("minimumAcceptedReleaseSequence")) is not int or update["minimumAcceptedReleaseSequence"] < int(floor["minimumAcceptedReleaseSequence"]):
            raise Reject("trust-state update attempts to lower minimum accepted release sequence")
        if type(update.get("sequence")) is not int or type(update.get("minimumAcceptedReleaseSequence")) is not int or update["minimumAcceptedReleaseSequence"] < 1:
            raise Reject("trust-state sequence/minimum must be positive integers")
        if update.get("signingRootFingerprint") != old_state["rootFingerprint"]:
            raise Reject("trust-state update not authorized by currently pinned root")
        if args.root_recovery:
            if update.get("signingKeyId") != "root-recovery" or update.get("signingCertificateFingerprint") != old_state["rootFingerprint"] or not update.get("recoveryReason"):
                raise Reject("root recovery update lacks explicit root authorization metadata")
            update_signer = directory / "root.pem"
        else:
            if update.get("signingKeyId") != old_state["signerKeyId"] or cert_fingerprint(directory / "signer.pem") != old_state["signerCertificateFingerprint"]:
                raise Reject("trust-state update signer does not match current authorized signer")
            if update.get("signingCertificateFingerprint") != cert_fingerprint(directory / "signer.pem"):
                raise Reject("trust-state signing-certificate fingerprint mismatch")
            update_signer = directory / "signer.pem"
        if cert_fingerprint(directory / "root.pem") != old_state["rootFingerprint"]:
            raise Reject("persisted trust root fingerprint mismatch")
        cms_verify_to_temp(args.trust_state, args.signature, update_signer, directory / "root.pem", directory)
        validate_state_time(update)
        new_root = pathlib.Path(args.next_root_cert) if args.next_root_cert else directory / "root.pem"
        if cert_fingerprint(new_root) != update["rootFingerprint"]:
            raise Reject("new trust root fingerprint does not match update")
        new_signer = pathlib.Path(args.next_signer_cert) if args.next_signer_cert else directory / "signer.pem"
        if cert_fingerprint(new_signer) != update["signerCertificateFingerprint"]:
            raise Reject("new signer certificate fingerprint does not match update")
        try:
            run("openssl", "verify", "-CAfile", str(new_root), str(new_signer))
        except subprocess.CalledProcessError as e:
            raise Reject("next signer certificate does not chain to next root") from e
        new_floor = dict(floor)
        new_floor.update({
            "trustStateSequence": int(update["sequence"]),
            "trustStateSha256": sha256(update_bytes),
            "minimumAcceptedReleaseSequence": int(update["minimumAcceptedReleaseSequence"]),
            "rootFingerprint": update["rootFingerprint"],
            "lastTrustedUtc": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        })
        atomic_write(directory, "trust-state.json", update_bytes)
        atomic_write(directory, "trust-state.cms", pathlib.Path(args.signature).read_bytes())
        atomic_write(directory, "state-signing-root.pem", (directory / "root.pem").read_bytes())
        atomic_write(directory, "state-signer.pem", update_signer.read_bytes())
        atomic_write(directory, "root.pem", new_root.read_bytes())
        atomic_write(directory, "signer.pem", new_signer.read_bytes())
        write_floor(directory, new_floor)
        snapshot_committed_state(directory, new_floor)
        print(f"TRUST UPDATE PASS: sequence={update['sequence']} minimumRelease={update['minimumAcceptedReleaseSequence']}")


def verify_release(args):
    directory = check_protected_dir(args.state_dir)
    with open(directory / ".lock", "a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        floor = load_floor(directory)
        if floor is None:
            raise Reject("verification refused: trust state not bootstrapped")
        recover_committed_state(directory, floor)
        state_bytes = (directory / "trust-state.json").read_bytes()
        if sha256(state_bytes) != floor["trustStateSha256"]:
            raise Reject("local trust-state differs from protected high-water digest")
        state = json.loads(state_bytes)
        if int(state["sequence"]) != int(floor["trustStateSequence"]):
            raise Reject("local trust-state sequence differs from protected floor")
        if state.get("rootFingerprint") != floor.get("rootFingerprint") or cert_fingerprint(directory / "root.pem") != floor.get("rootFingerprint"):
            raise Reject("active root does not match protected trust floor")
        if cert_fingerprint(directory / "state-signing-root.pem") != state.get("signingRootFingerprint"):
            raise Reject("trust-state signing root does not match signed state")
        if cert_fingerprint(directory / "state-signer.pem") != state.get("signingCertificateFingerprint"):
            raise Reject("trust-state signing certificate does not match signed state")
        validate_state_time(state)
        now = check_clock_floor(floor, state["allowedClockSkewSeconds"])
        for filename in ("trust-state.json", "trust-state.cms", "state-signer.pem", "state-signing-root.pem", "root.pem", "signer.pem"):
            secure_state_file(directory / filename)
        cms_verify_to_temp(directory / "trust-state.json", directory / "trust-state.cms", directory / "state-signer.pem", directory / "state-signing-root.pem", directory)
        validate_crl(args.crl, directory / "root.pem", state)
        validate_signer_chain(args.release_signer_cert, directory / "root.pem", args.crl)
        if cert_fingerprint(args.release_signer_cert) != state["signerCertificateFingerprint"]:
            raise Reject("release signer is not the authorized trust-state signer")
        cms_verify_to_temp(args.release_manifest, args.release_signature, args.release_signer_cert, directory / "root.pem", directory)
        release = read_json(args.release_manifest)
        rel = validate_metadata(release, allowed_clock_skew_seconds=state["allowedClockSkewSeconds"])
        expected = {
            "sourceSnapshotSha256": args.source_snapshot,
            "sourceManifestSha256": args.source_manifest,
            "ociManifestDigest": args.oci_manifest,
            "ociConfigDigest": args.oci_config,
        }
        if any(rel.get(k) != v for k, v in expected.items()):
            raise Reject("release identity does not match formally designated source/OCI")
        bound_artifacts = rel.get("artifacts", {})
        for name, expected_hash in (
            ("source-snapshot", rel["sourceSnapshotSha256"]),
            ("source-manifest", rel["sourceManifestSha256"]),
            ("oci-manifest", rel["ociManifestDigest"].removeprefix("sha256:")),
            ("oci-config", rel["ociConfigDigest"].removeprefix("sha256:")),
        ):
            if bound_artifacts.get(name, {}).get("sha256") != expected_hash:
                raise Reject(f"release artifact hash disagrees with identity field: {name}")
        if release.get("signer", {}).get("keyId") != state["signerKeyId"] or release.get("signer", {}).get("rootFingerprint") != state["rootFingerprint"]:
            raise Reject("release signer key ID is not authorized by trust state")
        sequence = int(rel["sequence"])
        minimum = max(int(floor["minimumAcceptedReleaseSequence"]), int(state["minimumAcceptedReleaseSequence"]))
        highest = int(floor["highestAcceptedReleaseSequence"])
        manifest_digest = file_hash(args.release_manifest)
        downgrade = None
        if sequence < minimum or sequence < highest:
            if not args.downgrade_authorization or not args.downgrade_signature:
                raise Reject(f"release sequence {sequence} below enforced floor {max(minimum, highest)}")
            cms_verify_to_temp(args.downgrade_authorization, args.downgrade_signature, directory / "root.pem", directory / "root.pem", directory)
            downgrade = read_json(args.downgrade_authorization)
            if downgrade.get("schema") != "fibermap.downgrade-authorization.v1" or downgrade.get("rootFingerprint") != state["rootFingerprint"]:
                raise Reject("downgrade authorization root/schema mismatch")
            if downgrade.get("targetManifestSha256") != manifest_digest or int(downgrade.get("targetReleaseSequence", -1)) != sequence or downgrade.get("targetOciManifestDigest") != rel.get("ociManifestDigest"):
                raise Reject("downgrade authorization does not bind the exact release identity")
            if utc_now() < parse_time(downgrade["notBefore"]) or utc_now() >= parse_time(downgrade["expiresAt"]):
                raise Reject("downgrade authorization is not currently valid")
            auth_id = downgrade.get("authorizationId")
            if not auth_id or auth_id in floor.get("consumedDowngradeAuthorizations", []):
                raise Reject("downgrade authorization missing or already consumed")
        if sequence == highest and floor.get("highestAcceptedReleaseSha256") != manifest_digest:
            raise Reject("same release sequence replayed with different manifest bytes")
        artifacts = rel.get("artifacts", {})
        for binding in args.artifact:
            name, path = binding.split("=", 1)
            item = artifacts.get(name)
            if not item or item.get("sha256") != file_hash(path) or int(item.get("bytes", -1)) != pathlib.Path(path).stat().st_size:
                raise Reject(f"artifact digest/size mismatch: {name}")
            signature = pathlib.Path(args.signature_dir) / f"{name}.p7s"
            cms_verify_to_temp(path, signature, args.release_signer_cert, directory / "root.pem", directory)
        required = {"source-snapshot", "source-manifest", "oci-manifest", "oci-config", "merged-sbom", "offline-sha256sums", "source-provenance", "migration-042"}
        if {binding.split("=", 1)[0] for binding in args.artifact} != required:
            raise Reject("verification requires all eight release artifact inputs")
        if downgrade:
            floor.setdefault("consumedDowngradeAuthorizations", []).append(downgrade["authorizationId"])
        elif sequence > highest:
            floor["highestAcceptedReleaseSequence"] = sequence
            floor["highestAcceptedReleaseSha256"] = manifest_digest
        floor["lastTrustedUtc"] = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        write_floor(directory, floor)
        print(f"RELEASE PASS: sequence={sequence} minimum={minimum} manifest=sha256:{manifest_digest}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("bootstrap")
    b.add_argument("--state-dir", required=True)
    b.add_argument("--trust-state", required=True)
    b.add_argument("--signature", required=True)
    b.add_argument("--root-cert", required=True)
    b.add_argument("--signer-cert", required=True)
    b.add_argument("--crl", required=True)
    b.set_defaults(func=bootstrap)
    u = sub.add_parser("install-update")
    u.add_argument("--state-dir", required=True)
    u.add_argument("--trust-state", required=True)
    u.add_argument("--signature", required=True)
    u.add_argument("--next-root-cert")
    u.add_argument("--next-signer-cert")
    u.add_argument("--current-crl", required=True)
    u.add_argument("--root-recovery", action="store_true", help="accept only an update directly signed by the currently pinned root with recoveryReason")
    u.set_defaults(func=install_update)
    v = sub.add_parser("verify")
    v.add_argument("--state-dir", required=True)
    v.add_argument("--release-manifest", required=True)
    v.add_argument("--release-signature", required=True)
    v.add_argument("--release-signer-cert", required=True)
    v.add_argument("--crl", required=True)
    v.add_argument("--signature-dir", required=True)
    v.add_argument("--source-snapshot", required=True)
    v.add_argument("--source-manifest", required=True)
    v.add_argument("--oci-manifest", required=True)
    v.add_argument("--oci-config", required=True)
    v.add_argument("--artifact", action="append", default=[], metavar="NAME=PATH")
    v.add_argument("--downgrade-authorization")
    v.add_argument("--downgrade-signature")
    v.set_defaults(func=verify_release)
    args = parser.parse_args()
    try:
        args.func(args)
    except (Reject, OSError, KeyError, ValueError, subprocess.CalledProcessError) as e:
        print(f"REJECT: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
