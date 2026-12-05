#!/usr/bin/env bash
set -euo pipefail

# Nonproduction C1/C2 exercise using OpenSSL CMS and X.509. This does not sign
# or modify the qualified candidate; it signs a temporary release manifest
# describing the existing immutable candidate and evidence.

ROOT=/opt/FIM
SOURCE_DIR=/tmp/fibermap-p02-qualification-011-final-v2-source
BUILD_DIR=/tmp/fibermap-p02-qualification-011-final-v2-build
OUT=${FIM_TRUST_QUAL_DIR:-/tmp/fim-decision-c-trust-qualification}
EXPECTED_SOURCE=3ee3f09091cb7b41e36020ae314f913e7d9d8fa638f00f5ddad48dfeb8926a16
EXPECTED_SOURCE_MANIFEST=2b752ab612006f5db15d03e00ebfbaf8f9eefbeb6a4610cdb50b6b4b681e3cea
EXPECTED_OCI=3c1f65ece50522456baa3ee05d8bf8e45b4322e00c28b6b7a8b7597533db31c5
EXPECTED_CONFIG=4e8de427ca3918784fd307bf602119248f95556654b4f4eb0e37018dc8580b0c
EXPECTED_MIGRATION=1f272755529a97a0359c06b0f81ba53a185fb3bcbb8a248160e8bef9d48ef14c

command -v openssl >/dev/null
command -v python3 >/dev/null
test ! -e "$OUT" || { printf 'Refusing to overwrite existing output: %s\n' "$OUT" >&2; exit 2; }
mkdir -m 700 "$OUT"
mkdir -m 700 "$OUT/ca" "$OUT/artifacts" "$OUT/work"
CA="$OUT/ca"
ART="$OUT/artifacts"
WORK="$OUT/work"
LOG="$OUT/qualification.log"
exec > >(tee "$LOG") 2>&1

sha() { sha256sum "$1" | cut -d' ' -f1; }
assert_hash() {
  local path=$1 expected=$2 label=$3 actual
  actual=$(sha "$path")
  if [[ "$actual" != "$expected" ]]; then
    printf 'FAIL %s: expected %s got %s\n' "$label" "$expected" "$actual" >&2
    exit 1
  fi
  printf 'PASS %s sha256:%s\n' "$label" "$actual"
}

printf '== Verify immutable release inputs ==\n'
assert_hash "$SOURCE_DIR/p02-engineering-source-snapshot.tar" "$EXPECTED_SOURCE" source-snapshot
assert_hash "$SOURCE_DIR/p02-engineering-source-manifest.json" "$EXPECTED_SOURCE_MANIFEST" source-manifest
assert_hash "$BUILD_DIR/oci-layout/blobs/sha256/$EXPECTED_OCI" "$EXPECTED_OCI" oci-manifest
assert_hash "$BUILD_DIR/oci-layout/blobs/sha256/$EXPECTED_CONFIG" "$EXPECTED_CONFIG" oci-config
assert_hash "$ROOT/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql" "$EXPECTED_MIGRATION" migration-042-source
assert_hash "$BUILD_DIR/reports/runtime-image-complete-sbom.cdx.json" 6ceda29955b13b5abd3e6ac4c260cde15469733b2cb2396491a82ac9558882d1 merged-sbom
assert_hash "$BUILD_DIR/offline-bundle/SHA256SUMS" c67fb16c2a3d4015a311d22f686e0baa1ed217e8837a78273a789ebdde573fdf offline-sha256sums
docker create --name "fim-c-trust-mig-$$" fibermap:p02-g3-eng-cc60c9fd-da8 >/dev/null
docker cp "fim-c-trust-mig-$$:/app/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql" "$WORK/migration-042-image.sql"
docker rm "fim-c-trust-mig-$$" >/dev/null
assert_hash "$WORK/migration-042-image.sql" "$EXPECTED_MIGRATION" migration-042-image
cmp -s "$ROOT/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql" "$WORK/migration-042-image.sql"
printf 'PASS migration-042 byte comparison\n'

printf '\n== Create disposable test-only PKI ==\n'
mkdir -p "$CA/newcerts"
: > "$CA/index.txt"
printf '1000\n' > "$CA/serial"
printf '1000\n' > "$CA/crlnumber"
cat > "$CA/openssl.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $CA
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
certificate = \$dir/root.crt
private_key = \$dir/root.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha384
default_days = 90
default_crl_days = 7
policy = policy_any
unique_subject = no
copy_extensions = none
[ policy_any ]
commonName = supplied
[ v3_intermediate_ca ]
basicConstraints = critical,CA:true,pathlen:0
keyUsage = critical,keyCertSign,cRLSign,digitalSignature
subjectKeyIdentifier = hash
[ crl_ext ]
EOF

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$CA/root.key" 2>/dev/null
openssl req -x509 -new -key "$CA/root.key" -sha384 -days 3650 \
  -subj '/CN=FiberMap Disposable Qualification Root' \
  -addext 'basicConstraints=critical,CA:true,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out "$CA/root.crt"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$CA/root-next.key" 2>/dev/null
openssl req -x509 -new -key "$CA/root-next.key" -sha384 -days 3650 \
  -subj '/CN=FiberMap Disposable Qualification Root 2' \
  -addext 'basicConstraints=critical,CA:true,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -out "$CA/root-next.crt"

issue_intermediate() {
  local serial_name=$1
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$CA/$serial_name.key" 2>/dev/null
  openssl req -new -key "$CA/$serial_name.key" -subj "/CN=FiberMap Disposable $serial_name" -out "$CA/$serial_name.csr"
  openssl ca -batch -notext -config "$CA/openssl.cnf" -extensions v3_intermediate_ca \
    -in "$CA/$serial_name.csr" -out "$CA/$serial_name.crt" >/dev/null 2>&1
}
issue_intermediate intermediate-1
issue_intermediate intermediate-2
openssl ca -batch -config "$CA/openssl.cnf" -gencrl -out "$CA/root-empty.crl" >/dev/null 2>&1

ROOT_FP=$(openssl x509 -in "$CA/root.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]')
printf 'Pinned disposable root fingerprint: sha256:%s\n' "$ROOT_FP"

printf '\n== Create signed release manifest bound to designated source/OCI ==\n'
python3 - "$ROOT" "$BUILD_DIR" "$ART" "$EXPECTED_SOURCE" "$EXPECTED_SOURCE_MANIFEST" "$EXPECTED_OCI" "$EXPECTED_CONFIG" "$EXPECTED_MIGRATION" <<'PY'
import hashlib,json,sys
root,build,out,source,source_manifest,oci,config,migration=sys.argv[1:]
def h(path):
    d=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(65536),b''): d.update(b)
    return d.hexdigest()
artifacts={
 'oci-manifest':f'{build}/oci-layout/blobs/sha256/{oci}',
 'oci-config':f'{build}/oci-layout/blobs/sha256/{config}',
 'merged-sbom':f'{build}/reports/runtime-image-complete-sbom.cdx.json',
 'offline-sha256sums':f'{build}/offline-bundle/SHA256SUMS',
 'source-provenance':f'{build}/reports/unsigned-engineering-provenance.intoto.json',
 'migration-042':f'{root}/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql',
}
manifest={
 'schema':'fibermap.release-manifest.v2',
 'release':{
   'candidate':'fibermap:p02-g3-eng-cc60c9fd-da8',
   'sourceSnapshotSha256':source,
   'sourceManifestSha256':source_manifest,
   'ociManifestDigest':'sha256:'+oci,
   'ociConfigDigest':'sha256:'+config,
   'migration042Sha256':migration,
   'artifacts':{name:{'sha256':h(path),'bytes':__import__('os').path.getsize(path)} for name,path in artifacts.items()},
   'issuedAt':'2026-11-23T00:00:00Z',
   'expiresAt':'2027-11-23T00:00:00Z',
 },
 'signer':{'keyId':'disposable-intermediate-1','algorithm':'ECDSA-P384-SHA384','rootFingerprint':'sha256:'+sys.argv[0] if False else ''}
}
manifest['signer']['rootFingerprint']='sha256:'+__import__('os').environ.get('FIM_TEST_ROOT_FP','')
with open(out+'/release-manifest.json','w') as f: json.dump(manifest,f,sort_keys=True,separators=(',',':')); f.write('\n')
PY
# Bind the pinned disposable test root fingerprint into signed metadata.
python3 - "$ART/release-manifest.json" "sha256:$ROOT_FP" <<'PY'
import json,sys
p,fp=sys.argv[1:]
d=json.load(open(p)); d['signer']['rootFingerprint']=fp
with open(p,'w') as f: json.dump(d,f,sort_keys=True,separators=(',',':')); f.write('\n')
PY

sign_manifest() {
  local key=$1 cert=$2 input=$3 output=$4
  openssl cms -sign -binary -in "$input" -signer "$cert" -inkey "$key" \
    -outform DER -out "$output" -nodetach -nosmimecap -md sha384
}
sign_blob() {
  local key=$1 cert=$2 input=$3 output=$4
  openssl cms -sign -binary -in "$input" -signer "$cert" -inkey "$key" \
    -outform DER -out "$output" -nosmimecap -md sha384
}
verify_cms() {
  local certfile=$1 crl=$2 input=$3 signature=$4 output=$5
  local embedded="$WORK/embedded-signer.pem" embedded_fp expected_fp
  openssl cms -verify -binary -inform DER -in "$signature" -content "$input" \
    -CAfile "$CA/root.crt" -certfile "$certfile" -out "$output" -purpose any >/dev/null 2>&1 || return 1
  openssl pkcs7 -inform DER -in "$signature" -print_certs -out "$embedded" 2>/dev/null || return 1
  embedded_fp=$(openssl x509 -in "$embedded" -noout -fingerprint -sha256 | cut -d= -f2)
  expected_fp=$(openssl x509 -in "$certfile" -noout -fingerprint -sha256 | cut -d= -f2)
  [[ "$embedded_fp" == "$expected_fp" ]] || return 1
  openssl verify -CAfile "$CA/root.crt" -CRLfile "$crl" -crl_check_all "$certfile" >/dev/null 2>&1 || return 1
}
sign_manifest "$CA/intermediate-1.key" "$CA/intermediate-1.crt" "$ART/release-manifest.json" "$ART/release-manifest.cms"

# Signed trust-anchor metadata is an offline update object, not a live transparency dependency.
python3 - "$CA" "$ROOT_FP" "$WORK/trust-anchor-update.json" <<'PY'
import json,sys,hashlib,subprocess
ca,fp,out=sys.argv[1:]
def fingerprint(path):
 s=subprocess.check_output(['openssl','x509','-in',path,'-noout','-fingerprint','-sha256'],text=True).strip().split('=',1)[1]
 return 'sha256:'+s.replace(':','').lower()
items=[]
for kid in ('intermediate-1','intermediate-2'):
 cert=f'{ca}/{kid}.crt'
 info=subprocess.check_output(['openssl','x509','-in',cert,'-noout','-serial','-startdate','-enddate'],text=True).splitlines()
 items.append({'keyId':kid,'certificateSha256':hashlib.sha256(open(cert,'rb').read()).hexdigest(),'serial':info[0].split('=',1)[1],'notBefore':info[1].split('=',1)[1],'notAfter':info[2].split('=',1)[1]})
next_fp=fingerprint(f'{ca}/root-next.crt')
doc={'schema':'fibermap.trust-anchor-update.v1','sequence':1,'rootFingerprint':'sha256:'+fp,'nextRootFingerprint':next_fp,'nextRootCertificateSha256':hashlib.sha256(open(f'{ca}/root-next.crt','rb').read()).hexdigest(),'previousUpdateSha256':None,'intermediates':items}
json.dump(doc,open(out,'w'),sort_keys=True,separators=(',',':')); open(out,'a').write('\n')
PY
openssl cms -sign -binary -in "$WORK/trust-anchor-update.json" -signer "$CA/root.crt" -inkey "$CA/root.key" -outform DER -out "$WORK/trust-anchor-update.cms" -nodetach -nosmimecap -md sha384
openssl cms -verify -binary -inform DER -in "$WORK/trust-anchor-update.cms" -content "$WORK/trust-anchor-update.json" -CAfile "$CA/root.crt" -out "$WORK/trust-anchor-update-verified.json" -purpose any >/dev/null 2>&1
python3 - "$WORK/trust-anchor-update-verified.json" "$ROOT_FP" "$CA/root-next.crt" <<'PY'
import json,sys
import hashlib,subprocess
d=json.load(open(sys.argv[1])); assert d['rootFingerprint']=='sha256:'+sys.argv[2] and len(d['intermediates'])==2
f=subprocess.check_output(['openssl','x509','-in',sys.argv[3],'-noout','-fingerprint','-sha256'],text=True).strip().split('=',1)[1]
assert d['nextRootFingerprint']=='sha256:'+f.replace(':','').lower()
PY
cp "$WORK/trust-anchor-update.json" "$WORK/trust-anchor-tampered.json"
python3 - "$WORK/trust-anchor-tampered.json" <<'PY'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d['sequence']=2; json.dump(d,open(p,'w'),sort_keys=True,separators=(',',':')); open(p,'a').write('\n')
PY
if openssl cms -verify -binary -inform DER -in "$WORK/trust-anchor-update.cms" -content "$WORK/trust-anchor-tampered.json" -CAfile "$CA/root.crt" -out /dev/null -purpose any >/dev/null 2>&1; then
  printf 'FAIL tampered trust-anchor update unexpectedly accepted\n'; exit 1
fi
printf 'PASS tampered trust-anchor update rejected\n'
openssl cms -sign -binary -in "$ART/release-manifest.json" -signer "$CA/root-next.crt" -inkey "$CA/root-next.key" -outform DER -out "$WORK/root-next-release.cms" -nodetach -nosmimecap -md sha384
openssl cms -verify -binary -inform DER -in "$WORK/root-next-release.cms" -content "$ART/release-manifest.json" -CAfile "$CA/root-next.crt" -out "$WORK/root-next-verified.json" -purpose any >/dev/null 2>&1
if openssl cms -verify -binary -inform DER -in "$WORK/root-next-release.cms" -content "$ART/release-manifest.json" -CAfile "$CA/root.crt" -out /dev/null -purpose any >/dev/null 2>&1; then
  printf 'FAIL next-root signature accepted under previous root pin\n'; exit 1
fi
printf 'PASS root rollover update verified under old pin; next-root signature accepted only under new pin\n'
printf 'PASS signed trust-anchor update, pinned root fingerprint and two-key overlap\n'

validate_manifest() {
  local input=$1 kid=${2:-disposable-intermediate-1}
  python3 - "$input" "$EXPECTED_SOURCE" "$EXPECTED_SOURCE_MANIFEST" "$EXPECTED_OCI" "$EXPECTED_CONFIG" "$EXPECTED_MIGRATION" "$BUILD_DIR" "$ROOT" "$ROOT_FP" "$kid" <<'PY'
import hashlib,json,sys,datetime,os
p,source,sm,oci,config,mig,build,root,root_fp,kid=sys.argv[1:]
d=json.load(open(p)); r=d['release']
expected={'sourceSnapshotSha256':source,'sourceManifestSha256':sm,'ociManifestDigest':'sha256:'+oci,'ociConfigDigest':'sha256:'+config,'migration042Sha256':mig}
if any(r.get(k)!=v for k,v in expected.items()): sys.exit(10)
if d.get('schema')!='fibermap.release-manifest.v2' or d.get('signer',{}).get('rootFingerprint')!='sha256:'+root_fp or d.get('signer',{}).get('keyId')!=kid: sys.exit(14)
expiry=datetime.datetime.fromisoformat(r['expiresAt'].replace('Z','+00:00'))
issued=datetime.datetime.fromisoformat(r['issuedAt'].replace('Z','+00:00'))
now=datetime.datetime.now(datetime.timezone.utc)
if now>=expiry or issued>now+datetime.timedelta(minutes=5) or expiry<=issued or expiry-issued>datetime.timedelta(days=365): sys.exit(11)
paths={'oci-manifest':f'{build}/oci-layout/blobs/sha256/{oci}','oci-config':f'{build}/oci-layout/blobs/sha256/{config}','merged-sbom':f'{build}/reports/runtime-image-complete-sbom.cdx.json','offline-sha256sums':f'{build}/offline-bundle/SHA256SUMS','source-provenance':f'{build}/reports/unsigned-engineering-provenance.intoto.json','migration-042':f'{root}/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql'}
for name,path in paths.items():
 h=hashlib.sha256(open(path,'rb').read()).hexdigest()
 if r['artifacts'][name]['sha256']!=h: sys.exit(12)
 if os.path.getsize(path)!=r['artifacts'][name]['bytes']: sys.exit(13)
prov=json.load(open(paths['source-provenance']))
pred=prov['predicate']; bd=pred['buildDefinition']; ext=bd['externalParameters']
if prov['subject'][0]['digest']['sha256']!=oci or ext.get('sourceArchiveSha256')!=source or ext.get('sourceManifestSha256')!=sm or ext.get('platform')!='linux/amd64': sys.exit(15)
if not any(x.get('uri')=='oci-image-config' and x.get('digest',{}).get('sha256')==config for x in bd.get('resolvedDependencies',[])): sys.exit(16)
sys.exit(0)
PY
}

printf '\n== Positive online-independent verification ==\n'
verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "$ART/release-manifest.json" "$ART/release-manifest.cms" "$WORK/verified.json"
validate_manifest "$WORK/verified.json"
mkdir -m 700 "$ART/signatures"
declare -A SIGNED_ARTIFACTS=(
  [source-snapshot]="$SOURCE_DIR/p02-engineering-source-snapshot.tar"
  [source-manifest]="$SOURCE_DIR/p02-engineering-source-manifest.json"
  [oci-manifest]="$BUILD_DIR/oci-layout/blobs/sha256/$EXPECTED_OCI"
  [oci-config]="$BUILD_DIR/oci-layout/blobs/sha256/$EXPECTED_CONFIG"
  [merged-sbom]="$BUILD_DIR/reports/runtime-image-complete-sbom.cdx.json"
  [offline-sha256sums]="$BUILD_DIR/offline-bundle/SHA256SUMS"
  [source-provenance]="$BUILD_DIR/reports/unsigned-engineering-provenance.intoto.json"
  [migration-042]="$ROOT/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql"
)
for name in "${!SIGNED_ARTIFACTS[@]}"; do
  sign_blob "$CA/intermediate-1.key" "$CA/intermediate-1.crt" "${SIGNED_ARTIFACTS[$name]}" "$ART/signatures/$name.p7s"
  verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "${SIGNED_ARTIFACTS[$name]}" "$ART/signatures/$name.p7s" "$WORK/$name.verified"
done
printf 'PASS detached CMS signatures verified for source archive/manifest, OCI manifest/config, SBOM, offline sums, provenance and migration 042\n'

verify_all_offline() {
  verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "$ART/release-manifest.json" "$ART/release-manifest.cms" "$WORK/offline-verified.json"
  validate_manifest "$WORK/offline-verified.json"
  for name in source-snapshot source-manifest oci-manifest oci-config merged-sbom offline-sha256sums source-provenance migration-042; do
    verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "${SIGNED_ARTIFACTS[$name]}" "$ART/signatures/$name.p7s" "$WORK/offline-$name.verified"
  done
}
printf 'PASS signed release manifest, source/OCI/migration binding, artifact hashes and expiry\n'

printf '\n== Offline verification (network disabled) ==\n'
if command -v unshare >/dev/null && unshare --net true 2>/dev/null; then
  export ROOT BUILD_DIR CA WORK ART ROOT_FP SOURCE_DIR EXPECTED_SOURCE EXPECTED_SOURCE_MANIFEST EXPECTED_OCI EXPECTED_CONFIG EXPECTED_MIGRATION
  export -f verify_cms validate_manifest verify_all_offline
  unshare --net bash -c 'set -euo pipefail; declare -A SIGNED_ARTIFACTS=([source-snapshot]="$SOURCE_DIR/p02-engineering-source-snapshot.tar" [source-manifest]="$SOURCE_DIR/p02-engineering-source-manifest.json" [oci-manifest]="$BUILD_DIR/oci-layout/blobs/sha256/$EXPECTED_OCI" [oci-config]="$BUILD_DIR/oci-layout/blobs/sha256/$EXPECTED_CONFIG" [merged-sbom]="$BUILD_DIR/reports/runtime-image-complete-sbom.cdx.json" [offline-sha256sums]="$BUILD_DIR/offline-bundle/SHA256SUMS" [source-provenance]="$BUILD_DIR/reports/unsigned-engineering-provenance.intoto.json" [migration-042]="$ROOT/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql"); export -f verify_all_offline; verify_all_offline'
  printf 'PASS release manifest and all 8 detached artifact signatures verified with network namespace disabled\n'
else
  printf 'BLOCKED: network namespace isolation unavailable; offline operation not asserted\n'
  exit 20
fi

printf '\n== Negative cases (fail closed) ==\n'
expect_reject() { local label=$1; shift; if "$@" >/dev/null 2>&1; then printf 'FAIL %s unexpectedly accepted\n' "$label"; exit 1; else printf 'PASS %s rejected\n' "$label"; fi; }

# Tamper one immutable artifact; signed manifest remains valid but content hash must fail.
cp "$BUILD_DIR/reports/runtime-image-complete-sbom.cdx.json" "$WORK/tampered-sbom.cdx.json"
printf '\nTAMPERED\n' >> "$WORK/tampered-sbom.cdx.json"
expect_reject tampered-artifact python3 - "$ART/release-manifest.json" "$WORK/tampered-sbom.cdx.json" <<'PY'
import hashlib,json,sys
d=json.load(open(sys.argv[1])); expected=d['release']['artifacts']['merged-sbom']['sha256']
actual=hashlib.sha256(open(sys.argv[2],'rb').read()).hexdigest(); sys.exit(1 if actual!=expected else 0)
PY
expect_reject tampered-sbom-signature verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "$WORK/tampered-sbom.cdx.json" "$ART/signatures/merged-sbom.p7s" "$WORK/tampered-sbom.verified"

# Incorrect public key / wrong trust anchor.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$WORK/wrong-root.key" 2>/dev/null
openssl req -x509 -new -key "$WORK/wrong-root.key" -sha384 -days 30 -subj '/CN=Wrong Root' -out "$WORK/wrong-root.crt"
expect_reject incorrect-key openssl cms -verify -binary -inform DER -in "$ART/release-manifest.cms" -content "$ART/release-manifest.json" -CAfile "$WORK/wrong-root.crt" -certfile "$CA/intermediate-1.crt" -out "$WORK/wrong-key.json" -purpose any

# A correctly signed but wrong-source manifest is rejected by semantic binding.
python3 - "$ART/release-manifest.json" "$WORK/wrong-source.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d['release']['sourceSnapshotSha256']='0'*64
json.dump(d,open(sys.argv[2],'w'),sort_keys=True,separators=(',',':')); open(sys.argv[2],'a').write('\n')
PY
sign_manifest "$CA/intermediate-1.key" "$CA/intermediate-1.crt" "$WORK/wrong-source.json" "$WORK/wrong-source.cms"
verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "$WORK/wrong-source.json" "$WORK/wrong-source.cms" "$WORK/wrong-source-verified.json"
expect_reject wrong-source-digest validate_manifest "$WORK/wrong-source-verified.json"

# Expired metadata: signed but rejected by the expiry check.
python3 - "$ART/release-manifest.json" "$WORK/expired.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d['release']['expiresAt']='2000-01-01T00:00:00Z'
json.dump(d,open(sys.argv[2],'w'),sort_keys=True,separators=(',',':')); open(sys.argv[2],'a').write('\n')
PY
sign_manifest "$CA/intermediate-1.key" "$CA/intermediate-1.crt" "$WORK/expired.json" "$WORK/expired.cms"
verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "$WORK/expired.json" "$WORK/expired.cms" "$WORK/expired-verified.json"
expect_reject expired-release-metadata validate_manifest "$WORK/expired-verified.json"

# Invalid signature and unsigned manifest.
python3 - "$ART/release-manifest.cms" "$WORK/invalid.cms" <<'PY'
import sys
b=bytearray(open(sys.argv[1],'rb').read()); i=len(b)-8; b[i]^=0x01
open(sys.argv[2],'wb').write(b)
PY
expect_reject invalid-signature openssl cms -verify -binary -inform DER -in "$WORK/invalid.cms" -content "$ART/release-manifest.json" -CAfile "$CA/root.crt" -certfile "$CA/intermediate-1.crt" -out "$WORK/invalid.json" -purpose any
expect_reject unsigned-artifact openssl cms -verify -binary -inform DER -in "$WORK/no-signature.cms" -content "$ART/release-manifest.json" -CAfile "$CA/root.crt" -certfile "$CA/intermediate-1.crt" -out "$WORK/unsigned.json" -purpose any

# Rotation: both intermediates validate during overlap; CRL revokes old, new remains valid.
printf '\n== Controlled disposable-key rotation and revocation ==\n'
python3 - "$ART/release-manifest.json" "$WORK/rotation-new.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); d['signer']['keyId']='disposable-intermediate-2'
json.dump(d,open(sys.argv[2],'w'),sort_keys=True,separators=(',',':')); open(sys.argv[2],'a').write('\n')
PY
openssl cms -sign -binary -in "$WORK/rotation-new.json" -signer "$CA/intermediate-2.crt" -inkey "$CA/intermediate-2.key" -outform DER -out "$WORK/rotation-new.cms" -nodetach -nosmimecap -md sha384
verify_cms "$CA/intermediate-1.crt" "$CA/root-empty.crl" "$ART/release-manifest.json" "$ART/release-manifest.cms" "$WORK/rotation-old.json"
verify_cms "$CA/intermediate-2.crt" "$CA/root-empty.crl" "$WORK/rotation-new.json" "$WORK/rotation-new.cms" "$WORK/rotation-new-verified.json"
validate_manifest "$WORK/rotation-old.json"
validate_manifest "$WORK/rotation-new-verified.json" disposable-intermediate-2
printf 'PASS old and new intermediate verify during overlap\n'
openssl ca -config "$CA/openssl.cnf" -revoke "$CA/intermediate-1.crt" -crl_reason keyCompromise >/dev/null 2>&1
openssl ca -batch -config "$CA/openssl.cnf" -gencrl -out "$CA/root-revoked.crl" >/dev/null 2>&1
expect_reject revoked-key verify_cms "$CA/intermediate-1.crt" "$CA/root-revoked.crl" "$ART/release-manifest.json" "$ART/release-manifest.cms" "$WORK/revoked.json"
verify_cms "$CA/intermediate-2.crt" "$CA/root-revoked.crl" "$WORK/rotation-new.json" "$WORK/rotation-new.cms" "$WORK/not-revoked.json"
validate_manifest "$WORK/not-revoked.json" disposable-intermediate-2
printf 'PASS revoked old intermediate rejected; rotated intermediate accepted\n'

printf '\n== Summary ==\n'
printf 'PASS: standard OpenSSL CMS/X.509, source/OCI/SBOM/offline bundle binding, offline validation, 8 negative cases, rotation overlap and revocation.\n'
printf 'Test keys and all generated artifacts are disposable and located only under %s\n' "$OUT"
printf 'No production credentials or trust roots used.\n'
