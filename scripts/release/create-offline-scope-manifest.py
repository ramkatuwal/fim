#!/usr/bin/env python3
"""Hash and classify scoped archives in the non-release offline test bundle."""
import hashlib,json,pathlib,tarfile

BUNDLE=pathlib.Path(__import__('sys').argv[1] if len(__import__('sys').argv)>1 else 'artifacts/offline-bundle')
ARCHIVES={
 'application_runtime_image':'oci-images.tar',
 'verification_and_build_images':'test-oci-images.tar',
 'complete_source_baseline':'source-tree.tar',
 'verification_source':'verification-source.tar',
 'governance_and_historical_evidence':'governance-evidence.tar',
 'deployment_source':'deployment-files.tar',
}
SECRET_PARTS={'.env','.local-secrets','api-key.pem','api-cert.pem','release-private','signing-private'}
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 scopes={}
 for scope,filename in ARCHIVES.items():
  path=BUNDLE/filename
  if not path.is_file():raise SystemExit(f'missing scope archive: {filename}')
  members=[]; seen=set()
  with tarfile.open(path,'r:*') as archive:
   for member in archive.getmembers():
    name=member.name.removeprefix('./')
    parts=pathlib.PurePosixPath(name).parts
    if not name or name.startswith('/') or '..' in parts or name in seen:raise SystemExit(f'unsafe or duplicate tar member: {filename}:{name}')
    if member.issym() or member.islnk():
     target=pathlib.PurePosixPath(name).parent.joinpath(member.linkname)
     if member.linkname.startswith('/') or '..' in target.parts:raise SystemExit(f'unsafe tar link: {filename}:{name}')
     raise SystemExit(f'symlink/hardlink requires separate source review: {filename}:{name}')
    if not member.isfile():continue
    if any(secret in parts or any(part.endswith(secret) for part in parts) for secret in SECRET_PARTS):
     raise SystemExit(f'protected/secret-like path is forbidden in offline payload: {filename}:{name}')
    stream=archive.extractfile(member)
    if stream is None:raise SystemExit(f'cannot read archive member: {filename}:{name}')
    members.append({'path':name,'sha256':sha(stream.read()),'size':member.size})
    seen.add(name)
  members.sort(key=lambda x:x['path'])
  scopes[scope]={'archive':filename,'sha256':sha(path.read_bytes()),'memberCount':len(members),'members':members}
 doc={'schema':'fibermap-offline-bundle-scopes/v1','bundleKind':'NON-RELEASE TEST/REVIEW BUNDLE',
  'releaseEligible':False,'signed':False,'scopes':scopes,
  'protectedInputsExcluded':['deploy/worker-activation.env','deploy/worker-release.env','.local-secrets/**','.env'],
  'T39':'BLOCKED / NOT RUN; existing source tooling, if present in complete source snapshot, is retained but not executed or accepted.'}
 out=BUNDLE/'bundle-scope-manifest.json'
 out.write_text(json.dumps(doc,sort_keys=True,indent=2,ensure_ascii=False)+'\n')
 print(json.dumps({'scopeManifest':str(out),'scopeManifestSha256':sha(out.read_bytes()),'scopeCounts':{k:v['memberCount'] for k,v in scopes.items()}},sort_keys=True))
if __name__=='__main__':main()
