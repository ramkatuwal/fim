#!/usr/bin/env python3
"""Nonproduction test for separately versioned offline verifier distribution."""
import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile

ROOT=pathlib.Path('/opt/FIM')
VERIFIER_TOOL=ROOT/'scripts/release/offline-release-verifier.py'
PACKAGE_CHECKER=ROOT/'scripts/release/verify-verifier-tool-package.py'

def sh(*args,ok=True):
    p=subprocess.run([str(x) for x in args],text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    if ok and p.returncode: raise RuntimeError(p.stderr)
    return p

def digest(path): return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

def main():
    d=pathlib.Path(tempfile.mkdtemp(prefix='fim-verifier-tool-')); os.chmod(d,0o700)
    try:
        key=d/'root.key'; cert=d/'root.crt'; signer_key=d/'signer.key'; signer=d/'signer.crt'
        sh('openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-384','-out',key)
        sh('openssl','req','-x509','-new','-key',key,'-sha384','-days','3650','-subj','/CN=Disposable Tool Trust Root',
           '-addext','basicConstraints=critical,CA:true','-addext','keyUsage=critical,keyCertSign,cRLSign,digitalSignature','-out',cert)
        sh('openssl','genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-384','-out',signer_key)
        sh('openssl','req','-new','-key',signer_key,'-subj','/CN=Disposable Tool Signer','-out',d/'signer.csr')
        sh('openssl','x509','-req','-in',d/'signer.csr','-CA',cert,'-CAkey',key,'-CAcreateserial','-days','365','-sha384','-out',signer)
        rootfp='sha256:'+sh('openssl','x509','-in',cert,'-noout','-fingerprint','-sha256').stdout.strip().split('=',1)[1].replace(':','').lower()
        tool1=d/'offline-release-verifier-v1.py'; shutil.copyfile(VERIFIER_TOOL,tool1)
        now=dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        def manifest(seq,tool,previous=None):
            raw=tool.read_bytes()
            doc={'schema':'fibermap.verifier-tool-manifest.v1','toolName':'fibermap-offline-release-verifier',
                 'toolVersion':f'1.{seq}.0','sequence':seq,'previousManifestSha256':previous,
                 'toolSha256':hashlib.sha256(raw).hexdigest(),'toolBytes':len(raw),
                 'compatibleReleaseManifestSchemas':['fibermap.release-manifest.v2'],
                 'rootFingerprint':rootfp,'issuedAt':now.isoformat().replace('+00:00','Z'),
                 'allowedClockSkewSeconds':300,
                 'expiresAt':(now+dt.timedelta(days=30)).isoformat().replace('+00:00','Z')}
            return doc
        def sign(doc,name):
            mp=d/f'{name}.json'; mp.write_text(json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n')
            sig=d/f'{name}.cms'; sh('openssl','cms','-sign','-binary','-in',mp,'-signer',signer,'-inkey',signer_key,
                                     '-outform','DER','-out',sig,'-nodetach','-nosmimecap','-md','sha384')
            return mp,sig
        state=d/'protected-tool-state'; install_root=d/'installed-verifier'; mp1,sig1=sign(manifest(1,tool1),'tool1')
        base=['python3',PACKAGE_CHECKER,'bootstrap','--state-dir',state,'--install-root',install_root,'--manifest',mp1,'--signature',sig1,'--tool',tool1,
              '--root-cert',cert,'--signer-cert',signer,'--pinned-root-fingerprint',rootfp]
        sh(*base)
        floor=json.loads((state/'verifier-tool-floor.json').read_text())
        assert floor['sequence']==1 and floor['toolSha256']==hashlib.sha256(tool1.read_bytes()).hexdigest()
        installed1=install_root/floor['installedRelativePath']; assert digest(installed1)==floor['toolSha256'] and not (installed1.stat().st_mode & 0o222)
        tool2=d/'offline-release-verifier-v2.py'; tool2.write_bytes(tool1.read_bytes()+b'\n# nonproduction package revision 2\n')
        mp2,sig2=sign(manifest(2,tool2,floor['manifestSha256']),'tool2')
        update=['python3',PACKAGE_CHECKER,'update','--state-dir',state,'--install-root',install_root,'--manifest',mp2,'--signature',sig2,'--tool',tool2,
                '--root-cert',cert,'--signer-cert',signer,'--pinned-root-fingerprint',rootfp]
        sh(*update)
        floor2=json.loads((state/'verifier-tool-floor.json').read_text()); installed2=install_root/floor2['installedRelativePath']
        assert floor2['sequence']==2 and digest(installed2)==floor2['toolSha256']
        sh(*update,ok=False)
        sh('python3',PACKAGE_CHECKER,'update','--state-dir',state,'--install-root',install_root,'--manifest',mp1,'--signature',sig1,'--tool',tool1,
           '--root-cert',cert,'--signer-cert',signer,'--pinned-root-fingerprint',rootfp,ok=False)
        tampered=d/'tampered.py'; tampered.write_bytes(tool2.read_bytes()+b'altered')
        sh('python3',PACKAGE_CHECKER,'update','--state-dir',state,'--install-root',install_root,'--manifest',mp2,'--signature',sig2,'--tool',tampered,
           '--root-cert',cert,'--signer-cert',signer,'--pinned-root-fingerprint',rootfp,ok=False)
        badroot='sha256:'+'0'*64
        sh('python3',PACKAGE_CHECKER,'update','--state-dir',state,'--install-root',install_root,'--manifest',mp2,'--signature',sig2,'--tool',tool2,
           '--root-cert',cert,'--signer-cert',signer,'--pinned-root-fingerprint',badroot,ok=False)
        result={'schema':'fibermap.verifier-tool-package-tests.v1','result':'PASS',
                'tests':['authenticated initial bootstrap','signed v2 update','manifest replay rejected','tool downgrade rejected',
                         'tampered bytes rejected','wrong bootstrap pin rejected'],
                'toolSha256v1':floor['toolSha256'],'toolSha256v2':hashlib.sha256(tool2.read_bytes()).hexdigest(),
                'compatibleReleaseSchemas':['fibermap.release-manifest.v2'],'rootFingerprint':rootfp,
                'productionKeys':'none; disposable keys shredded by harness'}
        (d/'results.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result,indent=2)); print('VERIFIER_TOOL_TEST_DIR='+str(d))
    finally:
        for p in d.rglob('*.key'):
            subprocess.run(['shred','-u',str(p)],check=True)

if __name__=='__main__': main()
