#!/usr/bin/env python3
"""Verify a nonproduction/production external anti-rollback witness receipt offline."""
import argparse
import datetime as dt
import hashlib
import json
import pathlib
import secrets
import subprocess
import sys
import tempfile

class Reject(Exception): pass

def cmd(*args):
    return subprocess.run([str(a) for a in args],check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)

def sha(path): return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

def fingerprint(cert):
    text=cmd('openssl','x509','-in',cert,'-noout','-fingerprint','-sha256').stdout.strip()
    return 'sha256:'+text.split('=',1)[1].replace(':','').lower()

def parse_time(value): return dt.datetime.fromisoformat(value.replace('Z','+00:00')).astimezone(dt.timezone.utc)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--receipt',required=True); p.add_argument('--signature',required=True)
    p.add_argument('--root-cert',required=True); p.add_argument('--signer-cert',required=True); p.add_argument('--pinned-root-fingerprint',required=True)
    p.add_argument('--expected-nonce',required=True)
    p.add_argument('--security-floor',required=True); p.add_argument('--release-manifest',required=True)
    a=p.parse_args()
    try:
        floor_path=pathlib.Path(a.security_floor); floor=json.loads(floor_path.read_bytes())
        receipt_bytes=pathlib.Path(a.receipt).read_bytes(); receipt=json.loads(receipt_bytes)
        if fingerprint(a.root_cert)!=a.pinned_root_fingerprint or receipt.get('witnessRootFingerprint')!=a.pinned_root_fingerprint:
            raise Reject('witness root pin mismatch')
        if receipt.get('schema')!='fibermap.security-state-witness.v1': raise Reject('unsupported witness schema')
        if not secrets.compare_digest(str(receipt.get('requestNonce','')),a.expected_nonce): raise Reject('witness receipt challenge nonce mismatch')
        if fingerprint(a.signer_cert)!=receipt.get('signerCertificateFingerprint'): raise Reject('witness signer certificate mismatch')
        with tempfile.NamedTemporaryFile() as out:
            cmd('openssl','cms','-verify','-binary','-inform','DER','-in',a.signature,'-content',a.receipt,
                '-CAfile',a.root_cert,'-certfile',a.signer_cert,'-out',out.name,'-purpose','any')
        now=dt.datetime.now(dt.timezone.utc)
        if now < parse_time(receipt['issuedAt']) or now >= parse_time(receipt['expiresAt']): raise Reject('witness receipt not currently valid')
        if receipt.get('localSecurityFloorSha256')!=sha(floor_path): raise Reject('witness is not bound to current local floor')
        if receipt.get('trustStateSha256')!=floor.get('trustStateSha256') or int(receipt.get('trustStateSequence',-1))!=int(floor.get('trustStateSequence',-2)):
            raise Reject('witness trust-state checkpoint mismatch')
        if receipt.get('releaseManifestSha256')!=sha(a.release_manifest): raise Reject('witness release manifest binding mismatch')
        release=json.loads(pathlib.Path(a.release_manifest).read_bytes())['release']
        if int(receipt.get('releaseSequence',-1))!=int(release['sequence']): raise Reject('witness release sequence mismatch')
        old_seq=int(floor.get('witnessSequence',0))
        old_digest=floor.get('witnessReceiptSha256')
        if int(receipt.get('witnessSequence',0))<=old_seq: raise Reject('witness response replay/downgrade')
        if receipt.get('previousWitnessReceiptSha256')!=old_digest: raise Reject('witness receipt chain mismatch')
        print('WITNESS PASS: signed receipt binds current floor, trust state and exact release; sequence is newer')
    except (Reject,OSError,ValueError,KeyError,subprocess.CalledProcessError) as e:
        print(f'WITNESS REJECT: {e}',file=sys.stderr); return 1
    return 0

if __name__=='__main__': sys.exit(main())
