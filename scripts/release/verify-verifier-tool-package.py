#!/usr/bin/env python3
"""Authenticate an offline verifier-tool package with OpenSSL CMS and a separate sequence floor."""

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile


class Reject(Exception):
    pass


def run(*args):
    return subprocess.run([str(x) for x in args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def write_immutable(path, data, mode):
    with open(path,'xb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    os.chmod(path,mode)


def fp(path):
    s=subprocess.run(['openssl','x509','-in',str(path),'-noout','-fingerprint','-sha256'],check=True,text=True,stdout=subprocess.PIPE).stdout.strip().split('=',1)[1]
    return 'sha256:'+s.replace(':','').lower()


def check_dir(path, create=False):
    p=pathlib.Path(path)
    if create:
        p.mkdir(mode=0o700,parents=True,exist_ok=True)
        os.chmod(p,0o700)
    st=p.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)&0o077 or os.geteuid()!=0:
        raise Reject('verifier-tool state must be a root-owned mode-0700 directory and run as root')
    return p


def verify_manifest(args):
    directory=check_dir(args.state_dir,create=(args.mode=='bootstrap'))
    install_root=check_dir(args.install_root,create=True)
    versions=install_root/'versions'
    versions.mkdir(mode=0o700,exist_ok=True); os.chmod(versions,0o700)
    with open(directory/'.lock','a+b') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        manifest_bytes=pathlib.Path(args.manifest).read_bytes()
        manifest=json.loads(manifest_bytes)
        if manifest.get('schema')!='fibermap.verifier-tool-manifest.v1': raise Reject('unsupported verifier-tool manifest schema')
        if fp(args.root_cert)!=args.pinned_root_fingerprint: raise Reject('bootstrap root pin mismatch')
        if manifest.get('rootFingerprint')!=args.pinned_root_fingerprint: raise Reject('manifest root identity mismatch')
        try:
            with tempfile.NamedTemporaryFile(dir=directory) as verified:
                run('openssl','cms','-verify','-binary','-inform','DER','-in',args.signature,'-content',args.manifest,
                    '-CAfile',args.root_cert,'-certfile',args.signer_cert,'-out',verified.name,'-purpose','any')
            run('openssl','verify','-CAfile',args.root_cert,args.signer_cert)
        except subprocess.CalledProcessError as e:
            raise Reject('tool manifest signature or signer chain invalid') from e
        tool=pathlib.Path(args.tool)
        if digest(tool)!=manifest.get('toolSha256') or tool.stat().st_size!=int(manifest.get('toolBytes',-1)):
            raise Reject('verifier-tool bytes/size differ from signed manifest')
        if not isinstance(manifest.get('sequence'),int) or type(manifest.get('sequence')) is not int or manifest['sequence']<1:
            raise Reject('verifier-tool sequence invalid')
        compatible=manifest.get('compatibleReleaseManifestSchemas')
        if not isinstance(compatible,list) or 'fibermap.release-manifest.v2' not in compatible:
            raise Reject('tool package is not declared compatible with the governed release-manifest schema')
        expires=dt.datetime.fromisoformat(manifest['expiresAt'].replace('Z','+00:00'))
        issued=dt.datetime.fromisoformat(manifest['issuedAt'].replace('Z','+00:00'))
        now=dt.datetime.now(dt.timezone.utc)
        skew=manifest.get('allowedClockSkewSeconds')
        if type(skew) is not int or skew<0: raise Reject('tool manifest must carry signed nonnegative clock-skew policy')
        if now>=expires or issued>now+dt.timedelta(seconds=skew) or expires<=issued: raise Reject('verifier-tool manifest expired or has invalid time bounds')
        floor_path=directory/'verifier-tool-floor.json'
        floor=None
        if floor_path.exists():
            st=floor_path.lstat()
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid!=0 or stat.S_IMODE(st.st_mode)&0o077:
                raise Reject('verifier-tool floor ownership/mode invalid')
            floor=json.loads(floor_path.read_text())
            if floor.get('pinnedRootFingerprint')!=args.pinned_root_fingerprint:
                raise Reject('verifier-tool bootstrap root changed')
        if args.mode=='bootstrap':
            if floor is not None: raise Reject('bootstrap refused: verifier-tool floor already exists')
            if manifest['sequence']!=1: raise Reject('bootstrap tool sequence must be 1')
        else:
            if floor is None: raise Reject('tool update refused: verifier-tool bootstrap absent')
            if manifest['sequence']<=int(floor['sequence']): raise Reject('verifier-tool replay/downgrade rejected')
            if manifest.get('previousManifestSha256')!=floor['manifestSha256']:
                raise Reject('tool update does not extend installed manifest')
        version_dir=versions/f"{manifest['sequence']:020d}-{manifest['toolSha256'][:16]}"
        if version_dir.exists(): raise Reject('verifier-tool version directory already exists')
        version_dir.mkdir(mode=0o700)
        installed=version_dir/'offline-release-verifier.py'
        write_immutable(installed,tool.read_bytes(),0o555)
        if digest(installed)!=manifest['toolSha256']:
            raise Reject('installed verifier-tool copy failed digest verification')
        write_immutable(version_dir/'manifest.json',pathlib.Path(args.manifest).read_bytes(),0o444)
        write_immutable(version_dir/'manifest.cms',pathlib.Path(args.signature).read_bytes(),0o444)
        vfd=os.open(version_dir,os.O_RDONLY|getattr(os,'O_DIRECTORY',0)); os.fsync(vfd); os.close(vfd)
        vfd=os.open(versions,os.O_RDONLY|getattr(os,'O_DIRECTORY',0)); os.fsync(vfd); os.close(vfd)
        floor_doc={'schema':'fibermap.verifier-tool-floor.v1','sequence':manifest['sequence'],
                   'manifestSha256':hashlib.sha256(manifest_bytes).hexdigest(),'toolSha256':manifest['toolSha256'],
                   'installedRelativePath':str(installed.relative_to(install_root)),
                   'pinnedRootFingerprint':args.pinned_root_fingerprint,'compatibleReleaseManifestSchemas':manifest.get('compatibleReleaseManifestSchemas',[])}
        temp=directory/'.verifier-tool-floor.tmp'
        with open(temp,'w') as f:
            json.dump(floor_doc,f,sort_keys=True,separators=(',',':')); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(temp,0o600); os.replace(temp,floor_path)
        dfd=os.open(directory,os.O_RDONLY|getattr(os,'O_DIRECTORY',0)); os.fsync(dfd); os.close(dfd)
        print(f"PASS verifier tool {manifest['toolVersion']} sequence={manifest['sequence']} sha256:{manifest['toolSha256']}")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode',choices=['bootstrap','update'])
    p.add_argument('--state-dir',required=True); p.add_argument('--manifest',required=True); p.add_argument('--signature',required=True)
    p.add_argument('--tool',required=True); p.add_argument('--install-root',required=True); p.add_argument('--root-cert',required=True); p.add_argument('--signer-cert',required=True)
    p.add_argument('--pinned-root-fingerprint',required=True)
    a=p.parse_args()
    try: verify_manifest(a)
    except (Reject,OSError,ValueError,KeyError,subprocess.CalledProcessError) as e:
        print(f"REJECT: {e}",file=sys.stderr); return 1
    return 0


if __name__=='__main__': sys.exit(main())
