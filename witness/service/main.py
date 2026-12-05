import argparse, json, os, secrets, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from server import serve
from auth.signer import EcdsaSigner
from auth.authorization import load_cert_authorizations


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--ca", required=True)
    ap.add_argument("--signing-key", required=True)
    ap.add_argument("--signing-cert", required=True, help="signer certificate for CMS receipts")
    ap.add_argument("--witness-identity", default="fibermap-witness")
    ap.add_argument("--root-fingerprint", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--roles", required=True, help="JSON map of client cert fingerprint -> certificate authorization record")
    ap.add_argument("--recovery-root-cert", help="root certificate PEM for recovery attestation")
    ap.add_argument("--approver-certs", help="JSON map of approver cert fingerprint -> PEM path")
    ap.add_argument("--crl", required=True, help="mandatory PEM CRL enforced on client certificates")
    args = ap.parse_args()
    fp_out = subprocess.run(["openssl", "x509", "-in", args.ca, "-noout", "-fingerprint", "-sha256"],
                            check=True, capture_output=True, text=True).stdout.strip()
    loaded_root_fp = "sha256:" + fp_out.split("=", 1)[1].replace(":", "").lower()
    if not secrets.compare_digest(loaded_root_fp, args.root_fingerprint):
        print("root fingerprint does not match loaded root certificate", file=sys.stderr)
        sys.exit(13)
    cert_authorizations = load_cert_authorizations(args.roles)
    approver_certs = None
    if args.approver_certs:
        with open(args.approver_certs) as f:
            approver_paths = json.load(f)
        approver_certs = {fp: open(path, "rb").read() for fp, path in approver_paths.items()}
    recovery_root_pem = open(args.recovery_root_cert, "rb").read() if args.recovery_root_cert else None
    signer = EcdsaSigner(args.signing_key, cert_path=args.signing_cert)
    serve(args.db, args.cert, args.key, args.ca, signer, args.root_fingerprint,
          args.host, args.port, witness_identity=args.witness_identity,
          cert_authorizations=cert_authorizations, approver_certs=approver_certs,
          recovery_root_cert_pem=recovery_root_pem, crl=args.crl)

if __name__ == "__main__":
    main()
