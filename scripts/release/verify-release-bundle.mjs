#!/usr/bin/env node
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { lstat, readFile, readdir } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { inspectOciLayout, sha256 } from './verify-oci-layout.mjs';

function argumentsMap(argv) {
  const result = new Map();
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i]?.startsWith('--') || !argv[i + 1]) throw new Error('arguments must be --name value pairs');
    result.set(argv[i].slice(2), argv[i + 1]);
  }
  return result;
}

function safeRelative(value) {
  if (typeof value !== 'string' || value.length === 0 || value.includes('\0') || value.includes('\\') || value.startsWith('/')) return false;
  return !value.split('/').some((part) => part === '..' || part === '.' || part === '');
}

function within(root, candidate) {
  const rel = relative(root, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

async function regularFile(root, rel) {
  if (!safeRelative(rel)) throw new Error(`unsafe relative path: ${String(rel)}`);
  const full = resolve(root, rel);
  if (!within(resolve(root), full)) throw new Error(`path escapes bundle root: ${rel}`);
  const st = await lstat(full);
  if (!st.isFile() || st.isSymbolicLink()) throw new Error(`not a regular bundle file: ${rel}`);
  return readFile(full);
}

async function allFiles(root, prefix = '') {
  const result = [];
  for (const entry of await readdir(resolve(root, prefix), { withFileTypes: true })) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (!safeRelative(rel)) throw new Error(`unsafe bundle member: ${rel}`);
    if (entry.isSymbolicLink()) throw new Error(`symlink is not allowed in release bundle: ${rel}`);
    if (entry.isDirectory()) result.push(...await allFiles(root, rel));
    else if (entry.isFile()) result.push(rel);
    else throw new Error(`unsupported bundle member type: ${rel}`);
  }
  return result.sort();
}

async function readTrustRoot(path, expectedHash, role) {
  const st = await lstat(path);
  if (!st.isFile() || st.isSymbolicLink()) throw new Error(`${role} trust root must be a regular non-symlink file`);
  const bytes = await readFile(path);
  if (sha256(bytes) !== expectedHash) throw new Error(`${role} trust root fingerprint mismatch`);
  const root = JSON.parse(bytes);
  if (root.schemaVersion !== 1 || !Array.isArray(root.keys)) throw new Error(`${role} trust root schema invalid`);
  return root;
}

function trustedKey(root, signatureRecord, role) {
  if (signatureRecord.algorithm !== 'Ed25519') throw new Error(`${role} signature algorithm is not allowed`);
  const revoked = new Set(root.revokedKeyIds ?? []);
  if (revoked.has(signatureRecord.keyId)) throw new Error(`${role} signing key is revoked`);
  const key = root.keys.find((candidate) => candidate.keyId === signatureRecord.keyId);
  if (!key || key.role !== role || key.status !== 'active') throw new Error(`${role} signer is not trusted/active`);
  if (key.algorithm !== 'Ed25519') throw new Error(`${role} trust key algorithm is not allowed`);
  const publicKey = createPublicKey(key.publicKeyPem);
  const fingerprint = sha256(publicKey.export({ type: 'spki', format: 'der' }));
  if (fingerprint !== key.fingerprintSha256) throw new Error(`${role} trust key fingerprint mismatch`);
  const now = Date.now();
  if (key.notBefore && now < Date.parse(key.notBefore)) throw new Error(`${role} signer is not yet valid`);
  if (key.notAfter && now > Date.parse(key.notAfter)) throw new Error(`${role} signer is expired`);
  if ((key.notBefore && !Number.isFinite(Date.parse(key.notBefore))) || (key.notAfter && !Number.isFinite(Date.parse(key.notAfter)))) {
    throw new Error(`${role} trust key validity interval is invalid`);
  }
  return publicKey;
}

function checkSignature(data, signatureRecord, root, role) {
  if (!signatureRecord || signatureRecord.schemaVersion !== 1 || typeof signatureRecord.signature !== 'string') {
    throw new Error(`${role} detached signature record is invalid`);
  }
  const publicKey = trustedKey(root, signatureRecord, role);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(signatureRecord.signature)) {
    throw new Error(`${role} signature encoding is invalid`);
  }
  const signature = Buffer.from(signatureRecord.signature, 'base64');
  if (!verifySignature(null, data, publicKey, signature)) throw new Error(`${role} signature verification failed`);
  return signatureRecord.keyId;
}

function parseChecksums(bytes) {
  const text = bytes.toString('utf8');
  const files = new Map();
  for (const line of text.split(/\r?\n/)) {
    if (!line) continue;
    const match = /^([a-f0-9]{64})  (.+)$/.exec(line);
    if (!match || !safeRelative(match[2]) || files.has(match[2])) throw new Error('checksum index has malformed/duplicate/unsafe entry');
    files.set(match[2], match[1]);
  }
  if (files.size === 0) throw new Error('checksum index is empty');
  return files;
}

function findProperty(sbom, name) {
  return (sbom.metadata?.properties ?? []).find((property) => property.name === name)?.value;
}

async function verifyBundle(args) {
  const bundle = resolve(args.get('bundle') ?? '');
  const platform = args.get('platform');
  const releaseTrustPath = args.get('release-trust-root');
  const releaseTrustHash = args.get('release-trust-root-sha256');
  const builderTrustPath = args.get('builder-trust-root');
  const builderTrustHash = args.get('builder-trust-root-sha256');
  if (!args.get('bundle') || !platform || !releaseTrustPath || !releaseTrustHash || !builderTrustPath || !builderTrustHash) {
    throw new Error('required flags: --bundle, --platform, --release-trust-root, --release-trust-root-sha256, --builder-trust-root, --builder-trust-root-sha256');
  }
  const releaseTrust = await readTrustRoot(releaseTrustPath, releaseTrustHash, 'release');
  const builderTrust = await readTrustRoot(builderTrustPath, builderTrustHash, 'builder');
  const paths = await allFiles(bundle);
  const special = new Set(['release-manifest.json','release-manifest.sig.json','provenance.sig.json','SHA256SUMS','SHA256SUMS.sig.json']);
  for (const name of special) if (!paths.includes(name)) throw new Error(`required bundle file missing: ${name}`);

  const manifestBytes = await regularFile(bundle, 'release-manifest.json');
  const manifest = JSON.parse(manifestBytes);
  if (manifest.schemaVersion !== 1) throw new Error('unsupported release manifest schema');
  if (!/^[a-f0-9]{40}$/.test(manifest.source?.commit ?? '') || !/^[a-f0-9]{40}$/.test(manifest.source?.tree ?? '')) {
    throw new Error('source commit/tree identity is missing or invalid');
  }
  if (!/^[a-f0-9]{64}$/.test(manifest.source?.manifestSha256 ?? '')) throw new Error('source path manifest digest is missing or invalid');
  const manifestSig = JSON.parse(await regularFile(bundle, 'release-manifest.sig.json'));
  const releaseKeyId = checkSignature(manifestBytes, manifestSig, releaseTrust, 'release');
  if (manifest.signing?.releaseKeyId !== manifestSig.keyId) throw new Error('release signer identity does not match signed manifest');

  const checksumBytes = await regularFile(bundle, 'SHA256SUMS');
  if (sha256(checksumBytes) !== manifest.checksumIndexSha256) throw new Error('checksum index digest does not match signed manifest');
  const checksumSig = JSON.parse(await regularFile(bundle, 'SHA256SUMS.sig.json'));
  checkSignature(checksumBytes, checksumSig, releaseTrust, 'release');
  const checksums = parseChecksums(checksumBytes);
  const payloadFiles = paths.filter((name) => !special.has(name));
  if (payloadFiles.length !== checksums.size || payloadFiles.some((name) => !checksums.has(name))) {
    throw new Error('bundle has missing or unlisted payload members');
  }
  for (const [name, expected] of checksums) {
    if (sha256(await regularFile(bundle, name)) !== expected) throw new Error(`payload checksum mismatch: ${name}`);
  }
  for (const [name, digest, label] of [
    [manifest.source?.archivePath, manifest.source?.archiveSha256, 'source archive'],
    [manifest.source?.manifestPath, manifest.source?.manifestSha256, 'source path manifest'],
  ]) {
    if (!safeRelative(name) || !/^[a-f0-9]{64}$/.test(digest ?? '') || checksums.get(name) !== digest || sha256(await regularFile(bundle,name)) !== digest) {
      throw new Error(`${label} is not bound by the signed checksum inventory`);
    }
  }

  const image = manifest.image;
  if (!image || !safeRelative(image.ociLayoutPath)) throw new Error('image OCI layout path invalid');
  if (manifest.platform?.os + '/' + manifest.platform?.architecture !== platform) throw new Error('release manifest platform mismatch');
  const oci = await inspectOciLayout(resolve(bundle, image.ociLayoutPath), image.manifestDigest, image.configDigest, platform);

  if (!Array.isArray(manifest.sboms)) throw new Error('source/image SBOM references are missing');
  const sourceSbomMeta=manifest.sboms.find((s)=>s.scope==='source');
  const imageSbomMeta=manifest.sboms.find((s)=>s.scope==='image');
  if (!sourceSbomMeta || !imageSbomMeta || manifest.sboms.length!==2) throw new Error('exactly one source and one image SBOM are required');
  for (const [meta,scope] of [[sourceSbomMeta,'source'],[imageSbomMeta,'image']]) {
    if (!safeRelative(meta.path)) throw new Error(`${scope} SBOM path invalid`);
    const bytes=await regularFile(bundle,meta.path);
    if (sha256(bytes)!==meta.sha256) throw new Error(`${scope} SBOM digest mismatch`);
    const sbom=JSON.parse(bytes);
    if (sbom.bomFormat!=='CycloneDX' || findProperty(sbom,'fibermap:sbom-scope')!==scope) throw new Error(`${scope} SBOM format/scope invalid`);
    if (scope==='image' && (findProperty(sbom,'fibermap:oci-manifest-digest')!==image.manifestDigest ||
      findProperty(sbom,'fibermap:oci-config-digest')!==image.configDigest)) throw new Error('image SBOM OCI linkage invalid');
    if (scope==='source' && findProperty(sbom,'fibermap:source-manifest-sha256')!==manifest.source.manifestSha256) {
      throw new Error('source SBOM source-manifest linkage invalid');
    }
  }

  const provenanceMeta = manifest.provenance;
  if (!provenanceMeta || !safeRelative(provenanceMeta.path)) throw new Error('provenance reference invalid');
  const provenanceBytes = await regularFile(bundle, provenanceMeta.path);
  if (sha256(provenanceBytes) !== provenanceMeta.sha256) throw new Error('provenance digest mismatch');
  const provenance = JSON.parse(provenanceBytes);
  const builderSig = JSON.parse(await regularFile(bundle, 'provenance.sig.json'));
  const builderKeyId = checkSignature(provenanceBytes, builderSig, builderTrust, 'builder');
  if (builderKeyId !== manifest.build?.builderKeyId) throw new Error('builder signer identity does not match manifest');
  if (provenance._type !== 'https://in-toto.io/Statement/v1' || !Array.isArray(provenance.subject)) throw new Error('provenance statement schema invalid');
  const hasSubject = provenance.subject.some((subject) => subject.digest?.sha256 === image.manifestDigest.replace(/^sha256:/, ''));
  if (!hasSubject) throw new Error('provenance subject does not match OCI manifest digest');
  if (provenance.predicate?.runDetails?.builder?.id !== manifest.build?.builderId) throw new Error('provenance builder identity mismatch');
  if (provenance.predicate?.buildDefinition?.externalParameters?.platform !== platform) throw new Error('provenance platform mismatch');
  if (provenance.predicate?.buildDefinition?.externalParameters?.sourceCommit !== manifest.source?.commit) throw new Error('provenance source commit mismatch');
  const materials = provenance.predicate?.buildDefinition?.resolvedDependencies;
  if (!Array.isArray(materials)) throw new Error('provenance materials are missing');
  const sourceMaterial = materials.some((m) => m.digest?.sha256 === manifest.source.archiveSha256);
  const sourceManifestMaterial = materials.some((m) => m.digest?.sha256 === manifest.source.manifestSha256);
  const lockDigest = manifest.source.lockfileSha256;
  if (!/^[a-f0-9]{64}$/.test(lockDigest ?? '') || !materials.some((m) => m.digest?.sha256 === lockDigest)) {
    throw new Error('provenance does not bind the dependency lockfile material');
  }
  if (!sourceMaterial || !sourceManifestMaterial) throw new Error('provenance does not bind the authorized source archive and path manifest');
  const materialDigest = (uri) => materials.find((m) => m.uri === uri)?.digest?.sha256;
  if (materialDigest('fibermap-source-sbom') !== sourceSbomMeta.sha256 ||
      materialDigest('fibermap-runtime-sbom') !== imageSbomMeta.sha256 ||
      provenance.predicate?.buildDefinition?.externalParameters?.sourceSbomSha256 !== sourceSbomMeta.sha256 ||
      provenance.predicate?.buildDefinition?.externalParameters?.runtimeSbomSha256 !== imageSbomMeta.sha256) {
    throw new Error('provenance SBOM references do not match signed source/image SBOMs');
  }

  if (manifest.migrationIdentity?.imageConfigDigest !== image.configDigest) throw new Error('migration image config identity mismatch');
  if (!/^[a-f0-9]{64}$/.test(manifest.migrationIdentity?.migrationRunnerSha256 ?? '')) throw new Error('migration runner digest missing/invalid');
  if (!/^[a-f0-9]{64}$/.test(manifest.migrationIdentity?.migrationSetSha256 ?? '')) throw new Error('migration set digest missing/invalid');
  const migrations = manifest.migrationIdentity?.requiredMigrations;
  if (!Array.isArray(migrations) || migrations.length === 0 || new Set(migrations).size !== migrations.length) throw new Error('required ordered migration set is invalid');
  if (migrations.some((name, i) => i > 0 && migrations[i - 1].localeCompare(name) > 0)) throw new Error('required migrations are not ordered');
  if (!Array.isArray(manifest.deploymentFiles)) throw new Error('deployment file hash list is missing');
  for (const file of manifest.deploymentFiles) {
    if (!safeRelative(file.path) || !/^[a-f0-9]{64}$/.test(file.sha256 ?? '')) throw new Error('deployment file entry invalid');
    if (checksums.get(file.path) !== file.sha256) throw new Error(`deployment file not checksum-bound: ${file.path}`);
  }
  return { result: 'PASS', releaseId: manifest.releaseId, platform, releaseKeyId, builderKeyId,
    ociManifestDigest: oci.manifestDigest, ociConfigDigest: oci.configDigest,
    sourceSbomSha256: sourceSbomMeta.sha256, imageSbomSha256: imageSbomMeta.sha256, provenanceSha256: provenanceMeta.sha256,
    payloadCount: checksums.size, migrationCount: migrations.length };
}

try {
  const args = argumentsMap(process.argv.slice(2));
  const result = await verifyBundle(args);
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
} catch (error) {
  process.stderr.write(`release verification failed: ${error.message}\n`);
  process.exitCode = 1;
}
