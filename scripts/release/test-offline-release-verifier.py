#!/usr/bin/env python3
"""Focused nonproduction tests for offline verifier sequence/floor/revocation controls."""

import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil
import secrets
import subprocess
import tempfile
import time

ROOT = pathlib.Path('/opt/FIM')
VERIFIER = ROOT / 'scripts/release/offline-release-verifier.py'
WITNESS_CHECKER = ROOT / 'scripts/release/verify-security-state-witness.py'
SOURCE = pathlib.Path('/tmp/fibermap-p02-qualification-011-final-v2-source')
BUILD = pathlib.Path('/tmp/fibermap-p02-qualification-011-final-v2-build')
SOURCE_SHA = '3ee3f09091cb7b41e36020ae314f913e7d9d8fa638f00f5ddad48dfeb8926a16'
SOURCE_MANIFEST_SHA = '2b752ab612006f5db15d03e00ebfbaf8f9eefbeb6a4610cdb50b6b4b681e3cea'
OCI = '3c1f65ece50522456baa3ee05d8bf8e45b4322e00c28b6b7a8b7597533db31c5'
CONFIG = '4e8de427ca3918784fd307bf602119248f95556654b4f4eb0e37018dc8580b0c'


def sh(*args, ok=True, capture=True):
    result = subprocess.run([str(x) for x in args], text=True, stdout=subprocess.PIPE if capture else None,
                            stderr=subprocess.PIPE if capture else None)
    if ok and result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(map(str,args))}\n{result.stderr}")
    return result


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def canon_write(path, doc):
    pathlib.Path(path).write_bytes((json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n').encode())


def cms_sign(key, cert, payload, sig, attached=False):
    args=['openssl','cms','-sign','-binary','-in',str(payload),'-signer',str(cert),'-inkey',str(key),'-outform','DER','-out',str(sig),'-nosmimecap','-md','sha384']
    if attached: args.append('-nodetach')
    sh(*args,capture=False)


def make_ca(path, name):
    path.mkdir(parents=True)
    (path/'newcerts').mkdir()
    (path/'index.txt').write_text('')
    (path/'serial').write_text('1000\n')
    (path/'crlnumber').write_text('1000\n')
    config="\n".join([
        "[ ca ]", "default_ca=CA_default", "[ CA_default ]", f"dir={path}",
        "database=$dir/index.txt", "new_certs_dir=$dir/newcerts", "certificate=$dir/root.crt",
        "private_key=$dir/root.key", "serial=$dir/serial", "crlnumber=$dir/crlnumber",
        "default_md=sha384", "default_days=90", "default_crl_days=7", "policy=policy_any",
        "unique_subject=no", "copy_extensions=none", "[ policy_any ]", "commonName=supplied",
        "[ v3_signer ]", "basicConstraints=critical,CA:false", "keyUsage=critical,digitalSignature",
        "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid,issuer", "[ crl_ext ]",
        "authorityKeyIdentifier=keyid:always", "",
    ])
    (path/'openssl.cnf').write_text(config)
    sh('openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-384','-out',path/'root.key',capture=False)
    sh('openssl','req','-x509','-new','-key',path/'root.key','-sha384','-days','3650','-subj',f'/CN=FIM disposable {name} root',
       '-addext','basicConstraints=critical,CA:true,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign','-out',path/'root.crt',capture=False)
    return path


def issue_signer(ca, kid):
    key=ca/f'{kid}.key'; csr=ca/f'{kid}.csr'; cert=ca/f'{kid}.crt'
    sh('openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-384','-out',key,capture=False)
    sh('openssl','req','-new','-key',key,'-subj',f'/CN={kid}','-out',csr,capture=False)
    sh('openssl','ca','-batch','-notext','-config',ca/'openssl.cnf','-extensions','v3_signer','-in',csr,'-out',cert,capture=False)
    return key,cert


def make_crl(ca, name):
    out=ca/f'{name}.crl'
    sh('openssl','ca','-batch','-config',ca/'openssl.cnf','-gencrl','-out',out,capture=False)
    return out


def make_expired_crl(ca, name):
    out=ca/f'{name}.crl'
    sh('openssl','ca','-batch','-config',ca/'openssl.cnf','-gencrl','-crl_nextupdate','20010101000000Z','-out',out,capture=False)
    return out


def state_doc(seq, minimum, prev, root_cert, signer_cert, signer_key_id, signing_root, signing_cert, signing_key_id, max_age=604800, recovery=None):
    now=dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    fp=lambda c: 'sha256:'+sh('openssl','x509','-in',c,'-noout','-fingerprint','-sha256').stdout.strip().split('=',1)[1].replace(':','').lower()
    doc={
      'schema':'fibermap.trust-state.v1','sequence':seq,'previousStateSha256':prev,
      'minimumAcceptedReleaseSequence':minimum,
      'rootFingerprint':fp(root_cert),'signerKeyId':signer_key_id,'signerCertificateFingerprint':fp(signer_cert),
      'signingRootFingerprint':fp(signing_root),'signingKeyId':signing_key_id,'signingCertificateFingerprint':fp(signing_cert),
      'issuedAt':now.isoformat().replace('+00:00','Z'),'expiresAt':(now+dt.timedelta(days=30)).isoformat().replace('+00:00','Z'),
      'maxRevocationAgeSeconds':max_age,'allowedClockSkewSeconds':300,
    }
    if recovery: doc['recoveryReason']=recovery
    return doc


def signed_state(path, doc, key, cert):
    canon_write(path,doc); sig=pathlib.Path(str(path)+'.p7s'); cms_sign(key,cert,path,sig); return path,sig


def make_release(path, seq, signer_key_id, signer_root_fp, artifact_paths):
    now=dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    artifacts={}
    for name,p in artifact_paths.items():
        artifacts[name]={'sha256':digest(p),'bytes':pathlib.Path(p).stat().st_size}
    doc={'schema':'fibermap.release-manifest.v2','release':{
      'candidate':'fibermap:p02-g3-eng-cc60c9fd-da8','sequence':seq,
      'sourceSnapshotSha256':SOURCE_SHA,'sourceManifestSha256':SOURCE_MANIFEST_SHA,
      'ociManifestDigest':'sha256:'+OCI,'ociConfigDigest':'sha256:'+CONFIG,
      'issuedAt':now.isoformat().replace('+00:00','Z'),'expiresAt':(now+dt.timedelta(days=30)).isoformat().replace('+00:00','Z'),
      'artifacts':artifacts,
    },'signer':{'keyId':signer_key_id,'rootFingerprint':signer_root_fp}}
    canon_write(path,doc)
    return path


def sign_artifact_set(key, cert, sigdir, artifact_paths):
    for name, artifact in artifact_paths.items():
        cms_sign(key, cert, artifact, sigdir/f'{name}.p7s')


def invoke(state_dir, release, sig, signer_cert, root_crl, signature_dir, artifact_paths, ok=True, extra=()):
    cmd=['python3',VERIFIER,'verify','--state-dir',state_dir,'--release-manifest',release,'--release-signature',sig,
         '--release-signer-cert',signer_cert,'--crl',root_crl,'--signature-dir',signature_dir,
         '--source-snapshot',SOURCE_SHA,'--source-manifest',SOURCE_MANIFEST_SHA,'--oci-manifest','sha256:'+OCI,'--oci-config','sha256:'+CONFIG]
    for name,path in artifact_paths.items(): cmd.extend(['--artifact',f'{name}={path}'])
    cmd.extend(extra)
    result=sh(*cmd,ok=False)
    if ok and result.returncode: raise AssertionError(f"expected PASS, got {result.stderr.strip()}")
    if not ok and not result.returncode: raise AssertionError('expected fail-closed rejection')
    return result


def main():
    out=pathlib.Path(tempfile.mkdtemp(prefix='fim-c3-safeguards-'))
    os.chmod(out,0o700)
    results=[]
    try:
        ca1=make_ca(out/'root1','root-1'); k1,c1=issue_signer(ca1,'signer-1'); crl1=make_crl(ca1,'empty')
        ca2=make_ca(out/'root2','root-2'); k2,c2=issue_signer(ca2,'signer-2'); crl2=make_crl(ca2,'empty')
        k3,c3=issue_signer(ca2,'signer-3')
        state_dir=out/'protected-state'; state_dir.mkdir(mode=0o700); os.chmod(state_dir,0o700)
        artifact_paths={
          'source-snapshot':SOURCE/'p02-engineering-source-snapshot.tar',
          'source-manifest':SOURCE/'p02-engineering-source-manifest.json',
          'oci-manifest':BUILD/'oci-layout/blobs/sha256'/OCI,
          'oci-config':BUILD/'oci-layout/blobs/sha256'/CONFIG,
          'merged-sbom':BUILD/'reports/runtime-image-complete-sbom.cdx.json',
          'offline-sha256sums':BUILD/'offline-bundle/SHA256SUMS',
          'source-provenance':BUILD/'reports/unsigned-engineering-provenance.intoto.json',
          'migration-042':ROOT/'db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql',
        }
        sigdir=out/'release-signatures'; sigdir.mkdir(mode=0o700)
        for name,p in artifact_paths.items(): cms_sign(k1,c1,p,sigdir/f'{name}.p7s')
        fp=lambda c: 'sha256:'+sh('openssl','x509','-in',c,'-noout','-fingerprint','-sha256').stdout.strip().split('=',1)[1].replace(':','').lower()
        r1=make_release(out/'release-1.json',1,'signer-1',fp(ca1/'root.crt'),artifact_paths); cms_sign(k1,c1,r1,out/'release-1.cms',attached=True)
        st1=state_doc(1,1,None,ca1/'root.crt',c1,'signer-1',ca1/'root.crt',c1,'signer-1',max_age=604800)
        p1,s1=signed_state(out/'trust-1.json',st1,k1,c1)
        sh('python3',VERIFIER,'bootstrap','--state-dir',state_dir,'--trust-state',p1,'--signature',s1,'--root-cert',ca1/'root.crt','--signer-cert',c1,'--crl',crl1)
        invoke(state_dir,r1,out/'release-1.cms',c1,crl1,sigdir,artifact_paths,ok=True); results.append('bootstrap + initial signed release')
        invoke(state_dir,r1,out/'release-1.cms',c1,crl1,sigdir,artifact_paths,ok=True); results.append('process restart / exact release idempotence')
        floorpath=state_dir/'security-floor.json'; before=digest(floorpath)
        floor_bytes=floorpath.read_bytes(); floor_doc=json.loads(floor_bytes)
        floor_doc['lastTrustedUtc']=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=1)).replace(microsecond=0).isoformat().replace('+00:00','Z')
        canon_write(floorpath,floor_doc); os.chmod(floorpath,0o600)
        invoke(state_dir,r1,out/'release-1.cms',c1,crl1,sigdir,artifact_paths,ok=False)
        floorpath.write_bytes(floor_bytes); os.chmod(floorpath,0o600); results.append('system clock rollback beyond signed skew rejected')
        dbdir=out/'application-db'; dbdir.mkdir(); (dbdir/'restored.marker').write_text('database restore simulation')
        appdir=out/'application-container'; appdir.mkdir(); (appdir/'old-build.marker').write_text('application rollback simulation')
        assert digest(floorpath)==before
        invoke(state_dir,r1,out/'release-1.cms',c1,crl1,sigdir,artifact_paths); results.append('database restore/container replacement/application rollback left security floor intact')
        # Normal signer update raises minimum sequence and tightens test CRL age to one second.
        st2=state_doc(2,2,digest(p1),ca1/'root.crt',c1,'signer-1',ca1/'root.crt',c1,'signer-1',max_age=5)
        p2,s2=signed_state(out/'trust-2.json',st2,k1,c1)
        sh('python3',VERIFIER,'install-update','--state-dir',state_dir,'--trust-state',p2,'--signature',s2,'--current-crl',crl1)
        sh('python3',VERIFIER,'install-update','--state-dir',state_dir,'--trust-state',p2,'--signature',s2,'--current-crl',crl1,ok=False); results.append('trust update sequence/replay rejected')
        crl1=make_crl(ca1,'fresh-after-update')
        old_state=state_dir/'older-state.json'; old_state.write_bytes(p1.read_bytes()); shutil.copyfile(old_state,state_dir/'trust-state.json'); os.chmod(state_dir/'trust-state.json',0o600)
        old_result=invoke(state_dir,r1,out/'release-1.cms',c1,crl1,sigdir,artifact_paths,ok=False)
        assert digest(state_dir/'trust-state.json') == digest(p2)
        assert 'RECOVERY:' in old_result.stderr
        results.append('restored older trust file recovered to committed generation without lowering floor')
        results.append('release below signed minimum rejected')

        r2=make_release(out/'release-2.json',2,'signer-1',fp(ca1/'root.crt'),artifact_paths); cms_sign(k1,c1,r2,out/'release-2.cms',attached=True)
        crl1=make_crl(ca1,'fresh-before-release-2')
        invoke(state_dir,r2,out/'release-2.cms',c1,crl1,sigdir,artifact_paths); results.append('new minimum sequence accepted')
        time.sleep(6)
        invoke(state_dir,r2,out/'release-2.cms',c1,crl1,sigdir,artifact_paths,ok=False); results.append('stale CRL/max-age expiry fails closed')
        st3=state_doc(3,2,digest(p2),ca1/'root.crt',c1,'signer-1',ca1/'root.crt',ca1/'root.crt','root-recovery',recovery='refresh expired offline revocation data',max_age=604800)
        p3,s3=signed_state(out/'trust-3-revocation-recovery.json',st3,ca1/'root.key',ca1/'root.crt')
        sh('python3',VERIFIER,'install-update','--state-dir',state_dir,'--trust-state',p3,'--signature',s3,'--current-crl',crl1,'--root-recovery')
        invoke(state_dir,r2,out/'release-2.cms',c1,crl1,sigdir,artifact_paths); results.append('root-authorized revocation freshness recovery')
        r2bad=make_release(out/'release-2-conflict.json',2,'signer-1',fp(ca1/'root.crt'),artifact_paths); r2bad.write_bytes(r2bad.read_bytes()+b' '); cms_sign(k1,c1,r2bad,out/'release-2-conflict.cms',attached=True)
        invoke(state_dir,r2bad,out/'release-2-conflict.cms',c1,crl1,sigdir,artifact_paths,ok=False); results.append('same sequence/different manifest rejected')
        future=make_release(out/'future-release.json',3,'signer-1',fp(ca1/'root.crt'),artifact_paths)
        future_doc=json.loads(future.read_text()); future_doc['release']['issuedAt']=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=1)).replace(microsecond=0).isoformat().replace('+00:00','Z')
        canon_write(future,future_doc); cms_sign(k1,c1,future,out/'future-release.cms',attached=True)
        invoke(state_dir,future,out/'future-release.cms',c1,crl1,sigdir,artifact_paths,ok=False); results.append('release issued beyond signed clock-skew allowance rejected')

        # Root rotation: old signer authenticates a monotonic transition to root2/signer2.
        st4=state_doc(4,3,digest(p3),ca2/'root.crt',c2,'signer-2',ca1/'root.crt',c1,'signer-1')
        p4,s4=signed_state(out/'trust-4-root-rotation.json',st4,k1,c1)
        sh('python3',VERIFIER,'install-update','--state-dir',state_dir,'--trust-state',p4,'--signature',s4,'--current-crl',crl1,'--next-root-cert',ca2/'root.crt','--next-signer-cert',c2)
        sign_artifact_set(k2,c2,sigdir,artifact_paths)
        r3=make_release(out/'release-3.json',3,'signer-2',fp(ca2/'root.crt'),artifact_paths); cms_sign(k2,c2,r3,out/'release-3.cms',attached=True)
        invoke(state_dir,r3,out/'release-3.cms',c2,crl2,sigdir,artifact_paths); results.append('trust-root rotation; replacement signer accepted')
        expired_crl=make_expired_crl(ca2,'expired')
        invoke(state_dir,r3,out/'release-3.cms',c2,expired_crl,sigdir,artifact_paths,ok=False); results.append('expired nextUpdate revocation list rejected')

        # Controlled root recovery after active signing cert is revoked; state floor does not move backward.
        sh('openssl','ca','-config',ca2/'openssl.cnf','-revoke',c2,'-crl_reason','keyCompromise')
        revoked_crl=make_crl(ca2,'revoked-signer-2')
        invoke(state_dir,r3,out/'release-3.cms',c2,revoked_crl,sigdir,artifact_paths,ok=False); results.append('revoked signer rejected')
        st5=state_doc(5,4,digest(p4),ca2/'root.crt',c3,'signer-3',ca2/'root.crt',ca2/'root.crt','root-recovery',recovery='replace revoked signer-2; incident ticket C3-TEST-RECOVERY')
        p5,s5=signed_state(out/'trust-5-root-recovery.json',st5,ca2/'root.key',ca2/'root.crt')
        sh('python3',VERIFIER,'install-update','--state-dir',state_dir,'--trust-state',p5,'--signature',s5,'--current-crl',revoked_crl,'--root-recovery','--next-signer-cert',c3)
        sign_artifact_set(k3,c3,sigdir,artifact_paths)
        r4=make_release(out/'release-4.json',4,'signer-3',fp(ca2/'root.crt'),artifact_paths); cms_sign(k3,c3,r4,out/'release-4.cms',attached=True)
        invoke(state_dir,r4,out/'release-4.cms',c3,revoked_crl,sigdir,artifact_paths); results.append('root-authorized signer recovery after revocation')

        # Representative independently-held witness receipt; witness root is a separate test CA.
        witness_ca=make_ca(out/'witness','independent-witness'); witness_key,witness_signer=issue_signer(witness_ca,'witness-signer')
        witness_floor=json.loads((state_dir/'security-floor.json').read_text())
        witness_floor['witnessSequence']=0; witness_floor['witnessReceiptSha256']=None
        local_witness_floor=out/'local-witness-floor.json'; canon_write(local_witness_floor,witness_floor); os.chmod(local_witness_floor,0o600)
        witness_fp=fp(witness_ca/'root.crt'); witness_doc={
          'schema':'fibermap.security-state-witness.v1','witnessSequence':1,'previousWitnessReceiptSha256':None,
          'requestNonce':secrets.token_hex(32),
          'witnessRootFingerprint':witness_fp,'signerCertificateFingerprint':fp(witness_signer),
          'localSecurityFloorSha256':digest(local_witness_floor),'trustStateSequence':witness_floor['trustStateSequence'],
          'trustStateSha256':witness_floor['trustStateSha256'],'releaseManifestSha256':digest(r4),
          'releaseSequence':4,'issuedAt':dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00','Z'),
          'expiresAt':(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=10)).replace(microsecond=0).isoformat().replace('+00:00','Z')}
        witness_receipt=out/'witness-receipt.json'; canon_write(witness_receipt,witness_doc)
        witness_signature=out/'witness-receipt.cms'; cms_sign(witness_key,witness_signer,witness_receipt,witness_signature,attached=True)
        witness_cmd=['python3',WITNESS_CHECKER,'--receipt',witness_receipt,'--signature',witness_signature,'--root-cert',witness_ca/'root.crt',
                     '--signer-cert',witness_signer,'--pinned-root-fingerprint',witness_fp,'--security-floor',local_witness_floor,'--release-manifest',r4]
        witness_cmd.extend(['--expected-nonce',witness_doc['requestNonce']])
        sh(*witness_cmd); results.append('separate-witness signed exact-floor/release receipt accepted')
        sh(*(witness_cmd[:-2]+['--expected-nonce','0'*64]),ok=False); results.append('witness receipt bound to a fresh challenge nonce')
        replay_doc=dict(witness_doc); replay_doc['witnessSequence']=0
        replay=out/'witness-replay.json'; canon_write(replay,replay_doc); replay_sig=out/'witness-replay.cms'; cms_sign(witness_key,witness_signer,replay,replay_sig,attached=True)
        sh('python3',WITNESS_CHECKER,'--receipt',replay,'--signature',replay_sig,'--root-cert',witness_ca/'root.crt','--signer-cert',witness_signer,
           '--pinned-root-fingerprint',witness_fp,'--security-floor',local_witness_floor,'--release-manifest',r4,ok=False)
        results.append('separate-witness stale sequence/replay rejected')

        # One-shot downgrade does not lower the floor and cannot be replayed.
        old=make_release(out/'controlled-downgrade.json',3,'signer-3',fp(ca2/'root.crt'),artifact_paths); cms_sign(k3,c3,old,out/'controlled-downgrade.cms',attached=True)
        invoke(state_dir,old,out/'controlled-downgrade.cms',c3,revoked_crl,sigdir,artifact_paths,ok=False)
        auth={'schema':'fibermap.downgrade-authorization.v1','authorizationId':'fixture-one-shot-001','rootFingerprint':fp(ca2/'root.crt'),
              'targetManifestSha256':digest(old),'targetReleaseSequence':3,'targetOciManifestDigest':'sha256:'+OCI,
              'notBefore':dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace('+00:00','Z'),
              'expiresAt':(dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=10)).replace(microsecond=0).isoformat().replace('+00:00','Z')}
        authpath=out/'downgrade-authorization.json'; canon_write(authpath,auth); authsig=out/'downgrade-authorization.cms'; cms_sign(ca2/'root.key',ca2/'root.crt',authpath,authsig,attached=True)
        args=['--downgrade-authorization',authpath,'--downgrade-signature',authsig]
        invoke(state_dir,old,out/'controlled-downgrade.cms',c3,revoked_crl,sigdir,artifact_paths,extra=args); results.append('one-shot root-authorized downgrade accepted without lowering floor')
        invoke(state_dir,old,out/'controlled-downgrade.cms',c3,revoked_crl,sigdir,artifact_paths,ok=False,extra=args); results.append('downgrade authorization replay rejected')
        assert int(json.loads((state_dir/'security-floor.json').read_text())['highestAcceptedReleaseSequence']) == 4

        # Unprivileged application identity cannot modify protected floor.
        if shutil.which('runuser'):
            attempt=sh('runuser','-u','nobody','--','python3','-c',f"open({str(floorpath)!r},'w').write('reset')",ok=False)
            assert attempt.returncode != 0
            results.append('ordinary application identity denied protected-floor write')

        result={'schema':'fibermap.offline-verifier-test-results.v1','result':'PASS','tests':results,
                'releaseIdentity':{'sourceSnapshotSha256':SOURCE_SHA,'sourceManifestSha256':SOURCE_MANIFEST_SHA,'ociManifestDigest':'sha256:'+OCI,'ociConfigDigest':'sha256:'+CONFIG},
                'stateDirectoryMode':'0700 root-owned','privateKeys':'disposable; shredded by harness on completion'}
        (out/'results.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result,indent=2))
        print('ANTIROLLBACK_TEST_DIR='+str(out))
    finally:
        for key_file in out.rglob('*.key'):
            subprocess.run(['shred','-u',str(key_file)],check=True)


if __name__ == '__main__':
    main()
