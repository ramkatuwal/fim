#!/usr/bin/env python3
"""Verify path-safe, scoped non-release offline bundle inventories/checksums."""
import hashlib,json,pathlib,tarfile,sys
BUNDLE=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else 'artifacts/offline-bundle')
ARCHIVES={'application_runtime_image':'oci-images.tar','verification_and_build_images':'test-oci-images.tar',
 'complete_source_baseline':'source-tree.tar','verification_source':'verification-source.tar',
 'governance_and_historical_evidence':'governance-evidence.tar','deployment_source':'deployment-files.tar'}
PROHIBITED={'.env','.local-secrets','api-key.pem','api-cert.pem','release-private','signing-private'}
SPECIAL={'SHA256SUMS','bundle-manifest.json','bundle-scope-manifest.json','runtime-image-inventory.json'}
def sha(b):return hashlib.sha256(b).hexdigest()
def safe_name(name):
 p=pathlib.PurePosixPath(name)
 return bool(name) and not name.startswith('/') and '\\' not in name and '..' not in p.parts and '.' not in p.parts
def no_secret_path(name):
 parts=pathlib.PurePosixPath(name).parts
 return not any(part in PROHIBITED or part.endswith('.env') for part in parts)
def fail(message):raise SystemExit(message)
def main():
 for required in SPECIAL|set(ARCHIVES.values()):
  if not (BUNDLE/required).is_file():fail(f'missing bundle member: {required}')
 sums={}
 for line in (BUNDLE/'SHA256SUMS').read_text().splitlines():
  pieces=line.split('  ',1)
  if len(pieces)!=2 or not safe_name(pieces[1]) or pieces[1] in sums:fail('malformed or duplicate SHA256SUMS entry')
  sums[pieces[1]]=pieces[0]
 for name,digest in sums.items():
  if not (BUNDLE/name).is_file() or sha((BUNDLE/name).read_bytes())!=digest:fail(f'checksum mismatch: {name}')
 expected={'bundle-manifest.json','bundle-scope-manifest.json','runtime-image-inventory.json',*ARCHIVES.values()}
 if set(sums)!=expected:fail('checksum index has missing or unexpected entries')
 scope=json.loads((BUNDLE/'bundle-scope-manifest.json').read_text())
 if scope.get('schema')!='fibermap-offline-bundle-scopes/v1' or scope.get('releaseEligible') is not False:fail('scope manifest is not explicitly non-release')
 if set(scope.get('scopes',{}))!=set(ARCHIVES):fail('scope names differ from expected archive set')
 for name,archive_name in ARCHIVES.items():
  record=scope['scopes'][name]
  archive_path=BUNDLE/archive_name
  if record.get('archive')!=archive_name or record.get('sha256')!=sha(archive_path.read_bytes()):fail(f'scope archive identity mismatch: {archive_name}')
  actual=[]; members={}
  with tarfile.open(archive_path,'r:*') as tar:
   for m in tar.getmembers():
    path=m.name.removeprefix('./')
    if not safe_name(path):fail(f'unsafe archive path: {archive_name}:{path}')
    if not no_secret_path(path):fail(f'protected path found in archive: {archive_name}:{path}')
    if m.issym() or m.islnk():fail(f'unreviewed link in archive: {archive_name}:{path}')
    if m.isfile():
     actual.append(path)
     members[path]=sha(tar.extractfile(m).read())
  recorded={entry['path']:entry['sha256'] for entry in record.get('members',[])}
  if sorted(actual)!=sorted(recorded) or members!=recorded:fail(f'archive member inventory mismatch: {archive_name}')
  if len(set(actual))!=len(actual):fail(f'duplicate archive path: {archive_name}')
 manifest=json.loads((BUNDLE/'bundle-manifest.json').read_text())
 if manifest.get('formatVersion')!=2 or manifest.get('releaseEligible') is not False or manifest.get('signed') is not False:fail('bundle manifest is not an explicit non-release candidate')
 for archive_name in [*ARCHIVES.values(),'bundle-scope-manifest.json','runtime-image-inventory.json']:
  if manifest.get('payloads',{}).get(archive_name)!=sha((BUNDLE/archive_name).read_bytes()):fail(f'bundle manifest payload digest mismatch: {archive_name}')
  source=set(scope['scopes']['complete_source_baseline']['members'][i]['path'] for i in range(len(scope['scopes']['complete_source_baseline']['members'])))
  checks=['db/migrations/041-phase-02-recovery-generation-escalation.sql','db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql','Containerfile','Containerfile.dockerignore','scripts/migrate.sh','scripts/release/verify-release-bundle.mjs','apps/worker/tsconfig.build.json','packages/contracts/tsconfig.json','packages/contracts/tsconfig.build.json','deploy/Caddyfile','deploy/keycloak/Containerfile']
 if not set(checks)<=source:fail('source baseline archive omits a runtime/release contract input')
 tests=set(e['path'] for e in scope['scopes']['verification_source']['members'])
 if 'apps/api/test/integration/phase02-upgrade.spec.ts' not in tests or 'apps/web/test/e2e/p00-golden-path.spec.ts' not in tests:fail('verification source archive lacks required tests')
 docs=set(e['path'] for e in scope['scopes']['governance_and_historical_evidence']['members'])
 if 'docs/phases/phase-02/G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md' not in docs:fail('governance evidence archive omits Amendment 005 design')
 print(json.dumps({'result':'PASS','scopeCount':len(ARCHIVES),'checksumCount':len(sums),'archiveMemberCounts':{k:v['memberCount'] for k,v in scope['scopes'].items()},'releaseEligible':False,'signed':False},sort_keys=True))
if __name__=='__main__':main()
