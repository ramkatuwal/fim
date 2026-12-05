import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { afterEach, describe, it } from 'node:test';

const verifier = new URL('../verify-release-bundle.mjs', import.meta.url).pathname;
const roots = [];
const hash = (b) => createHash('sha256').update(b).digest('hex');

async function treeFiles(root, prefix = '') {
  const files = [];
  for (const e of await readdir(join(root, prefix), { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${e.name}` : e.name;
    if (e.isDirectory()) files.push(...await treeFiles(root, rel));
    else files.push(rel);
  }
  return files.sort();
}

function signatureRecord(keyId, privateKey, bytes) {
  return { schemaVersion: 1, algorithm: 'Ed25519', keyId, signature: sign(null, bytes, privateKey).toString('base64') };
}

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'fibermap-release-verifier-'));
  roots.push(root);
  const bundle = join(root, 'bundle');
  await mkdir(bundle, { recursive: true });
  const releasePair = generateKeyPairSync('ed25519');
  const builderPair = generateKeyPairSync('ed25519');
  const pubPem = (pair) => pair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const fp = (pair) => hash(pair.publicKey.export({ type: 'spki', format: 'der' }));
  const releaseRoot = {
    schemaVersion: 1, revokedKeyIds: [], keys: [{ keyId: 'release-test', role: 'release', algorithm: 'Ed25519', status: 'active', publicKeyPem: pubPem(releasePair), fingerprintSha256: fp(releasePair) }],
  };
  const builderRoot = {
    schemaVersion: 1, revokedKeyIds: [], keys: [{ keyId: 'builder-test', role: 'builder', algorithm: 'Ed25519', status: 'active', publicKeyPem: pubPem(builderPair), fingerprintSha256: fp(builderPair) }],
  };
  const releaseTrust = join(root, 'release-trust.json');
  const builderTrust = join(root, 'builder-trust.json');
  await writeFile(releaseTrust, JSON.stringify(releaseRoot));
  await writeFile(builderTrust, JSON.stringify(builderRoot));
  const releaseTrustHash = hash(await readFile(releaseTrust));
  const builderTrustHash = hash(await readFile(builderTrust));

  const blobDir = join(bundle, 'oci', 'blobs', 'sha256');
  await mkdir(blobDir, { recursive: true });
  const writeBlob = async (name, bytes) => {
    const digest = hash(bytes);
    await writeFile(join(blobDir, digest), bytes);
    return { mediaType: name, digest: `sha256:${digest}`, size: bytes.length };
  };
  const config = await writeBlob('application/vnd.oci.image.config.v1+json', Buffer.from(JSON.stringify({ os: 'linux', architecture: 'amd64', config: { Env: ['NODE_ENV=production'] } })));
  const layer = await writeBlob('application/vnd.oci.image.layer.v1.tar', Buffer.from('fixture-layer-not-a-production-image'));
  const imageManifest = await writeBlob('application/vnd.oci.image.manifest.v1+json', Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: 'application/vnd.oci.image.manifest.v1+json', config, layers: [layer] })));
  await writeFile(join(bundle, 'oci', 'oci-layout'), JSON.stringify({ imageLayoutVersion: '1.0.0' }));
  await writeFile(join(bundle, 'oci', 'index.json'), JSON.stringify({ schemaVersion: 2, manifests: [{ ...imageManifest, platform: { os: 'linux', architecture: 'amd64' } }] }));
  const sourceBytes = Buffer.from('non-release fixture source archive');
  await writeFile(join(bundle, 'source-tree.tar'), sourceBytes);
  const sourceManifestBytes=Buffer.from(`${JSON.stringify({schema:'test-source-manifest'})}\n`);
  const sourceManifestSha256=hash(sourceManifestBytes);
  await writeFile(join(bundle,'source-manifest.json'),sourceManifestBytes);
  await mkdir(join(bundle, 'deployment'), { recursive: true });
  const deploymentBytes = Buffer.from('fixture-compose-control');
  await writeFile(join(bundle, 'deployment', 'compose.yml'), deploymentBytes);

  const manifestDigest = imageManifest.digest;
  const configDigest = config.digest;
  const imageSbom = {
    bomFormat: 'CycloneDX', specVersion: '1.5', version: 1,
    metadata: { properties: [
      { name: 'fibermap:sbom-scope', value: 'image' },
      { name: 'fibermap:oci-manifest-digest', value: manifestDigest },
      { name: 'fibermap:oci-config-digest', value: configDigest },
    ] }, components: [],
  };
  const sourceSbom = { bomFormat:'CycloneDX',specVersion:'1.5',version:1,
    metadata:{properties:[{name:'fibermap:sbom-scope',value:'source'},{name:'fibermap:source-manifest-sha256',value:sourceManifestSha256}]},components:[] };
  const imageSbomBytes = Buffer.from(`${JSON.stringify(imageSbom)}\n`);
  const sourceSbomBytes = Buffer.from(`${JSON.stringify(sourceSbom)}\n`);
  await writeFile(join(bundle, 'image-sbom.cdx.json'), imageSbomBytes);
  await writeFile(join(bundle, 'source-sbom.cdx.json'), sourceSbomBytes);
  const provenance = {
    _type: 'https://in-toto.io/Statement/v1', predicateType: 'https://slsa.dev/provenance/v1',
    subject: [{ name: 'fibermap-app', digest: { sha256: manifestDigest.slice('sha256:'.length) } }],
    predicate: {
      buildDefinition: { externalParameters: { platform: 'linux/amd64', sourceCommit: '0123456789012345678901234567890123456789', sourceSbomSha256:hash(sourceSbomBytes), runtimeSbomSha256:hash(imageSbomBytes) }, resolvedDependencies: [
        { uri: 'fibermap-source-archive', digest: { sha256: hash(sourceBytes) } },
        { uri: 'fibermap-source-path-manifest', digest: { sha256: sourceManifestSha256 } },
        { uri: 'pnpm-lock.yaml', digest: { sha256: 'c'.repeat(64) } },
        { uri: 'fibermap-source-sbom', digest: { sha256: hash(sourceSbomBytes) } },
        { uri: 'fibermap-runtime-sbom', digest: { sha256: hash(imageSbomBytes) } },
      ] },
      runDetails: { builder: { id: 'urn:fibermap:test-builder' } },
    },
  };
  const provenanceBytes = Buffer.from(`${JSON.stringify(provenance)}\n`);
  await writeFile(join(bundle, 'provenance.json'), provenanceBytes);
  const payloadPaths = (await treeFiles(bundle)).filter((p) => !['SHA256SUMS','release-manifest.json','release-manifest.sig.json','provenance.sig.json','SHA256SUMS.sig.json'].includes(p));
  const checksumLines = [];
  for (const path of payloadPaths) checksumLines.push(`${hash(await readFile(join(bundle,path)))}  ${path}`);
  const checksums = Buffer.from(`${checksumLines.join('\n')}\n`);
  await writeFile(join(bundle, 'SHA256SUMS'), checksums);
  const releaseManifest = {
    schemaVersion: 1, releaseId: 'fixture-not-for-release',
    source: { commit: '0123456789012345678901234567890123456789', tree: '1234567890123456789012345678901234567890', archivePath: 'source-tree.tar', archiveSha256: hash(sourceBytes), manifestPath:'source-manifest.json', lockfileSha256: 'c'.repeat(64), manifestSha256: sourceManifestSha256 },
    platform: { os: 'linux', architecture: 'amd64' },
    image: { ociLayoutPath: 'oci', manifestDigest, configDigest },
    sboms: [{scope:'source',path:'source-sbom.cdx.json',sha256:hash(sourceSbomBytes)},{scope:'image',path:'image-sbom.cdx.json',sha256:hash(imageSbomBytes)}],
    provenance: { path: 'provenance.json', sha256: hash(provenanceBytes) },
    checksumIndexSha256: hash(checksums),
    build: { builderId: 'urn:fibermap:test-builder', builderKeyId: 'builder-test' },
    signing: { releaseKeyId: 'release-test' },
    migrationIdentity: { imageConfigDigest: configDigest, migrationRunnerSha256: 'a'.repeat(64), migrationSetSha256: 'b'.repeat(64), requiredMigrations: ['027-one.sql','028-two.sql'] },
    deploymentFiles: [{ path: 'deployment/compose.yml', sha256: hash(deploymentBytes) }],
  };
  const manifestBytes = Buffer.from(`${JSON.stringify(releaseManifest)}\n`);
  await writeFile(join(bundle, 'release-manifest.json'), manifestBytes);
  await writeFile(join(bundle, 'release-manifest.sig.json'), JSON.stringify(signatureRecord('release-test', releasePair.privateKey, manifestBytes)));
  await writeFile(join(bundle, 'provenance.sig.json'), JSON.stringify(signatureRecord('builder-test', builderPair.privateKey, provenanceBytes)));
  await writeFile(join(bundle, 'SHA256SUMS.sig.json'), JSON.stringify(signatureRecord('release-test', releasePair.privateKey, checksums)));
  return { root, bundle, releaseTrust, builderTrust, releaseTrustHash, builderTrustHash, releaseRoot, releasePair };
}

function invoke(f, extra = []) {
  return spawnSync(process.execPath, [verifier,
    '--bundle', f.bundle,
    '--platform', 'linux/amd64',
    '--release-trust-root', f.releaseTrust,
    '--release-trust-root-sha256', f.releaseTrustHash,
    '--builder-trust-root', f.builderTrust,
    '--builder-trust-root-sha256', f.builderTrustHash,
    ...extra], { encoding: 'utf8' });
}

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('offline release verifier with temporary non-production keys', () => {
  it('verifies signed manifest, trusted provenance, checksums, OCI descriptors and platform', async () => {
    const f = await fixture();
    const result = invoke(f);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(JSON.parse(result.stdout).result, 'PASS');
  });

  it('rejects payload tampering', async () => {
    const f = await fixture();
    const manifest = JSON.parse(await readFile(join(f.bundle, 'oci/index.json')));
    const blob = manifest.manifests[0].digest.slice('sha256:'.length);
    await writeFile(join(f.bundle, 'oci/blobs/sha256', blob), 'tampered');
    const result = invoke(f);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /checksum mismatch/);
  });

  it('rejects an untrusted release signer', async () => {
    const f = await fixture();
    const path = join(f.bundle, 'release-manifest.sig.json');
    const sig = JSON.parse(await readFile(path));
    sig.keyId = 'unknown-key';
    await writeFile(path, JSON.stringify(sig));
    const result = invoke(f);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /not trusted/);
  });

  it('rejects a revoked release signer', async () => {
    const f = await fixture();
    f.releaseRoot.revokedKeyIds = ['release-test'];
    await writeFile(f.releaseTrust, JSON.stringify(f.releaseRoot));
    f.releaseTrustHash = hash(await readFile(f.releaseTrust));
    const result = invoke(f);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /revoked/);
  });

  it('rejects an expired release signer', async () => {
    const f = await fixture();
    f.releaseRoot.keys[0].notAfter = '2000-01-01T00:00:00.000Z';
    await writeFile(f.releaseTrust, JSON.stringify(f.releaseRoot));
    f.releaseTrustHash = hash(await readFile(f.releaseTrust));
    const result = invoke(f);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /signer is expired/);
  });

  it('rejects an expired builder signer', async () => {
    const f = await fixture();
    const trust = JSON.parse(await readFile(f.builderTrust));
    trust.keys[0].notAfter = '2000-01-01T00:00:00.000Z';
    await writeFile(f.builderTrust, JSON.stringify(trust));
    f.builderTrustHash = hash(await readFile(f.builderTrust));
    const result = invoke(f);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /signer is expired/);
  });

  it('rejects a revoked or untrusted builder signer', async () => {
    const f = await fixture();
    const path = join(f.bundle, 'provenance.sig.json');
    const signature = JSON.parse(await readFile(path));
    signature.keyId = 'unknown-builder';
    await writeFile(path, JSON.stringify(signature));
    const result = invoke(f);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /builder signer is not trusted/);
  });

  it('requires the externally supplied trust root', async () => {
    const f = await fixture();
    const result = spawnSync(process.execPath, [verifier,
      '--bundle', f.bundle, '--platform', 'linux/amd64',
      '--release-trust-root', join(f.root, 'absent-trust.json'), '--release-trust-root-sha256', '0'.repeat(64),
      '--builder-trust-root', f.builderTrust, '--builder-trust-root-sha256', f.builderTrustHash], { encoding: 'utf8' });
    assert.notEqual(result.status, 0);
  });

  it('rejects a platform mismatch', async () => {
    const f = await fixture();
    const result = spawnSync(process.execPath, [verifier,
      '--bundle', f.bundle, '--platform', 'linux/arm64',
      '--release-trust-root', f.releaseTrust, '--release-trust-root-sha256', f.releaseTrustHash,
      '--builder-trust-root', f.builderTrust, '--builder-trust-root-sha256', f.builderTrustHash], { encoding: 'utf8' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /platform mismatch/);
  });
});
