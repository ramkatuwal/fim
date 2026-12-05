#!/usr/bin/env python3
"""Write non-release offline bundle metadata after its scoped payloads exist."""
import hashlib,json,pathlib,subprocess,sys
BUNDLE=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else 'artifacts/offline-bundle')
ROOT=pathlib.Path.cwd()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def image_id(ref):
 return subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',ref],text=True).strip()
proposal005=pathlib.Path('/tmp/fibermap-p02-b1-runtime-package-design/G2-P02-DESIGN-AMENDMENT-PROPOSAL-005-RUNTIME-PACKAGING-AND-RELEASE-BOUNDARY.md')
proposal005_sha='b1427892f2fef686057011d02136bb90303a8319772814d311cae6079fbab592'
if not proposal005.is_file() or sha(proposal005)!=proposal005_sha:
 raise SystemExit('approved Amendment 005 design input missing or hash mismatch')
images={
 'applicationRuntime':{'reference':sys.argv[2],'imageConfigId':image_id(sys.argv[2]),'scope':'runtime app candidate; not OCI release identity'},
 'databaseRuntimeDependency':{'reference':sys.argv[3],'imageConfigId':image_id(sys.argv[3]),'scope':'runtime dependency image'},
 'nodeBuildBase':{'reference':sys.argv[4],'imageConfigId':image_id(sys.argv[4]),'scope':'pinned build material/test support'},
 'keycloakTestDependency':{'reference':sys.argv[5],'imageConfigId':image_id(sys.argv[5]),'scope':'test/development support'},
 'browserTest':{'reference':sys.argv[6],'imageConfigId':image_id(sys.argv[6]),'scope':'verification image; not runtime'},
 'integrationTest':{'reference':sys.argv[7],'imageConfigId':image_id(sys.argv[7]),'scope':'verification image; not runtime'},
}
scopes={}
for name in ['oci-images.tar','test-oci-images.tar','source-tree.tar','verification-source.tar','governance-evidence.tar','deployment-files.tar','bundle-scope-manifest.json','runtime-image-inventory.json']:
 p=BUNDLE/name
 if p.is_file():scopes[name]=sha(p)
doc={'formatVersion':2,'bundleKind':'NON-RELEASE CANDIDATE OFFLINE VERIFICATION BUNDLE',
 'releaseEligible':False,'signed':False,
 'repository':{'branch':subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip(),
  'head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
  'tree':subprocess.check_output(['git','rev-parse','HEAD^{tree}'],cwd=ROOT,text=True).strip(),
  'dirty':bool(subprocess.check_output(['git','status','--porcelain=v1'],cwd=ROOT))},
 'images':images,'payloads':scopes,
 'approvedDesigns':{'Proposal004':'9b5caed3ce4cfdb6eb96eaee16a35cb4ef4f86a960a9c18309e59e61f8587ba9','Amendment003R2':'e2d49d77022c47a4670c5f51b9d32177db81d7b6bd00e283ad4eba614865da24','Amendment005DesignOnly':proposal005_sha},
 'notes':['Test image IDs are not immutable OCI manifest digests.','This local bundle is unsigned and not a governed release.','Protected environment files and host secrets are excluded.','T39 remains BLOCKED / NOT RUN.']}
(BUNDLE/'bundle-manifest.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
print(json.dumps({'bundleManifestSha256':sha(BUNDLE/'bundle-manifest.json'),'images':images},sort_keys=True))
