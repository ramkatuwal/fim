#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const args = process.argv.slice(2);
const options = new Map();
for (let i = 0; i < args.length; i += 2) {
  if (!args[i]?.startsWith('--') || !args[i + 1]) throw new Error('arguments must be --name value pairs');
  options.set(args[i].slice(2), args[i + 1]);
}
for (const key of ['source-manifest', 'build-record', 'oci-layout', 'source-sbom', 'runtime-sbom', 'output']) {
  if (!options.has(key)) throw new Error(`missing --${key}`);
}
const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sourceManifestPath = resolve(options.get('source-manifest'));
const buildRecordPath = resolve(options.get('build-record'));
const layout = resolve(options.get('oci-layout'));
const sourceSbomPath = resolve(options.get('source-sbom'));
const runtimeSbomPath = resolve(options.get('runtime-sbom'));
const sourceManifestBytes = await readFile(sourceManifestPath);
const sourceManifest = JSON.parse(sourceManifestBytes);
const buildRecord = JSON.parse(await readFile(buildRecordPath, 'utf8'));
const index = JSON.parse(await readFile(resolve(layout, 'index.json'), 'utf8'));
if (buildRecord.releaseEligible !== false || buildRecord.signed !== false ||
    buildRecord.status !== 'UNSIGNED_ENGINEERING_CANDIDATE_NOT_A_RELEASE') {
  throw new Error('build record is not explicitly candidate-only');
}
if (buildRecord.source.sourceManifestSha256 !== digest(sourceManifestBytes) ||
    buildRecord.source.sourceArchiveSha256 !== sourceManifest.snapshot.sha256 ||
    buildRecord.source.sourceDateEpoch !== sourceManifest.source.sourceDateEpoch) {
  throw new Error('build record and source manifest identity differ');
}
if (!Array.isArray(index.manifests) || index.manifests.length !== 1) {
  throw new Error('engineering candidate OCI index must have exactly one image manifest');
}
const descriptor = index.manifests[0];
const manifestBytes = await readFile(resolve(layout, 'blobs/sha256', descriptor.digest.slice(7)));
if (digest(manifestBytes) !== descriptor.digest.slice(7)) throw new Error('OCI manifest digest mismatch');
const manifest = JSON.parse(manifestBytes);
const configBytes = await readFile(resolve(layout, 'blobs/sha256', manifest.config.digest.slice(7)));
if (digest(configBytes) !== manifest.config.digest.slice(7)) throw new Error('OCI config digest mismatch');
const config = JSON.parse(configBytes);
const sourceSbomBytes = await readFile(sourceSbomPath);
const runtimeSbomBytes = await readFile(runtimeSbomPath);
const sourceSbom = JSON.parse(sourceSbomBytes.toString('utf8'));
const runtimeSbom = JSON.parse(runtimeSbomBytes.toString('utf8'));
const buildKitVersion = /BuildKit version:\s*([^\s]+)/.exec(buildRecord.builder?.buildxInspect ?? '')?.[1];
if (!buildKitVersion) throw new Error('build record does not identify the BuildKit version');
const builderImage = buildRecord.builder.builderImage;
const builderImageDigest = /@sha256:([a-f0-9]{64})$/.exec(builderImage ?? '')?.[1];
if (buildRecord.builder.driver === 'docker-container' && !builderImageDigest) {
  throw new Error('container builder image is not pinned by digest');
}
const actualBuilderId = `${buildRecord.builder.driver}; Docker Engine ${buildRecord.builder.dockerClientServerVersions}; ${buildRecord.builder.buildxVersion}; BuildKit ${buildKitVersion}; builder ${buildRecord.builder.builderName}; image ${builderImage}; context ${buildRecord.builder.dockerContext}`;
const sourceProperty = (bom, name) => bom.metadata?.properties?.find((p) => p.name === name)?.value;
if (sourceProperty(sourceSbom, 'fibermap:source-manifest-sha256') !== digest(sourceManifestBytes)) {
  throw new Error('source SBOM is not bound to the source-input manifest');
}
if (sourceProperty(runtimeSbom, 'fibermap:oci-manifest-digest') !== `sha256:${descriptor.digest.slice(7)}` ||
    sourceProperty(runtimeSbom, 'fibermap:oci-config-digest') !== manifest.config.digest.slice(7) ||
    sourceProperty(runtimeSbom, 'fibermap:source-manifest-sha256') !== digest(sourceManifestBytes)) {
  throw new Error('runtime-image SBOM identity does not match source and OCI');
}

const sourceInputByPath = new Map(sourceManifest.decisions.map((entry) => [entry.path, entry]));
const sbomHash = digest(sourceSbomBytes);
const runtimeSbomHash = digest(runtimeSbomBytes);
const lockfile = sourceInputByPath.get('pnpm-lock.yaml');
const containerfile = sourceInputByPath.get('Containerfile');
const dockerignore = sourceInputByPath.get('Containerfile.dockerignore');
if (!lockfile?.sha256 || !containerfile?.sha256 || !dockerignore?.sha256) {
  throw new Error('required build inputs are absent from source decision manifest');
}
if (containerfile.sha256 !== buildRecord.build.containerfileSha256 ||
    dockerignore.sha256 !== buildRecord.build.containerfileDockerignoreSha256 ||
    lockfile.sha256 !== buildRecord.build.lockfileSha256) {
  throw new Error('recorded build input hashes differ from frozen source manifest');
}

const statement = {
  _type: 'https://in-toto.io/Statement/v1',
  predicateType: 'https://slsa.dev/provenance/v1',
  subject: [{ name: 'fibermap-application', digest: { sha256: descriptor.digest.slice(7) } }],
  predicate: {
    buildDefinition: {
      buildType: 'https://fibermap.example/buildtypes/p02-unsigned-engineering-oci/v1',
      externalParameters: {
        platform: 'linux/amd64',
        sourceCommit: sourceManifest.source.head,
        sourceTree: sourceManifest.source.headTree,
        sourceArchiveSha256: sourceManifest.snapshot.sha256,
        sourceManifestSha256: digest(sourceManifestBytes),
        sourceDateEpoch: buildRecord.source.sourceDateEpoch,
        sourceSbomSha256: sbomHash,
        runtimeImageSbomSha256: runtimeSbomHash,
        builderId: actualBuilderId,
        releaseEligible: false,
        signed: false,
      },
      resolvedDependencies: [
        { uri: 'fibermap-p02-source-snapshot', digest: { sha256: sourceManifest.snapshot.sha256 } },
        { uri: 'fibermap-p02-source-manifest', digest: { sha256: digest(sourceManifestBytes) } },
        { uri: 'source-date-epoch', digest: { sha256: digest(Buffer.from(String(buildRecord.source.sourceDateEpoch))) } },
        { uri: 'Containerfile', digest: { sha256: containerfile.sha256 } },
        { uri: 'Containerfile.dockerignore', digest: { sha256: dockerignore.sha256 } },
        { uri: 'pnpm-lock.yaml', digest: { sha256: lockfile.sha256 } },
        { uri: buildRecord.build.baseImage.split('@')[0], digest: { sha256: /@sha256:([a-f0-9]{64})$/.exec(buildRecord.build.baseImage)?.[1] } },
        ...(builderImageDigest
          ? [{ uri: 'buildkit-builder-image', digest: { sha256: builderImageDigest } }]
          : []),
        { uri: 'fibermap-source-sbom', digest: { sha256: sbomHash } },
        { uri: 'fibermap-runtime-image-sbom', digest: { sha256: runtimeSbomHash } },
        { uri: 'oci-image-config', digest: { sha256: manifest.config.digest.slice(7) } },
      ],
    },
    runDetails: {
      builder: { id: actualBuilderId },
      metadata: {
        invocationId: buildRecord.invocationId,
        startedOn: buildRecord.startedOn,
        finishedOn: buildRecord.finishedOn,
        buildLogSha256: buildRecord.build.buildLogSha256,
        dockerArchiveSha256: buildRecord.build.dockerArchiveSha256,
      },
    },
  },
  'x-fibermap-candidate-status': 'UNSIGNED, UNTRUSTED LOCAL ENGINEERING EVIDENCE; NOT RELEASE PROVENANCE',
};
const output = resolve(options.get('output'));
await writeFile(output, `${JSON.stringify(statement, null, 2)}\n`);
process.stdout.write(`${JSON.stringify({
  output,
  provenanceSha256: digest(await readFile(output)),
  subjectManifest: `sha256:${descriptor.digest.slice(7)}`,
  configDigest: manifest.config.digest,
  sourceManifestSha256: digest(sourceManifestBytes),
  sourceSbomSha256: sbomHash,
  runtimeImageSbomSha256: runtimeSbomHash,
  builder: statement.predicate.runDetails.builder.id,
  signed: false,
  releaseEligible: false,
}, null, 2)}\n`);
