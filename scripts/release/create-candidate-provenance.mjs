#!/usr/bin/env node
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

function argsMap(argv) {
  const values = new Map();
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i]?.startsWith('--') || !argv[i + 1]) throw new Error('arguments must be --name value pairs');
    values.set(argv[i].slice(2), argv[i + 1]);
  }
  return values;
}
const args = argsMap(process.argv.slice(2));
const required = ['source-commit','source-tree','source-manifest-sha256','lockfile-sha256',
  'containerfile-sha256','platform','builder-id','oci-manifest-digest','oci-config-digest',
  'source-sbom-sha256','runtime-sbom-sha256','output'];
for (const name of required) if (!args.has(name)) throw new Error(`missing --${name}`);
const hex = (name, length) => {
  const value = args.get(name);
  if (!new RegExp(`^[a-f0-9]{${length}}$`).test(value)) throw new Error(`invalid --${name}`);
  return value;
};
const commit = hex('source-commit', 40);
const tree = hex('source-tree', 40);
for (const key of ['source-manifest-sha256','lockfile-sha256','containerfile-sha256','oci-config-digest','source-sbom-sha256','runtime-sbom-sha256']) hex(key, 64);
const manifestDigest = args.get('oci-manifest-digest');
if (!/^sha256:[a-f0-9]{64}$/.test(manifestDigest)) throw new Error('invalid --oci-manifest-digest');
const [os, architecture] = args.get('platform').split('/');
if (!os || !architecture) throw new Error('platform must be os/architecture');
const builderId = args.get('builder-id');
if (!builderId.startsWith('untrusted-test:')) throw new Error('candidate provenance requires an explicitly untrusted-test builder id');

const statement = {
  _type: 'https://in-toto.io/Statement/v1',
  predicateType: 'https://slsa.dev/provenance/v1',
  subject: [{ name: 'fibermap-application', digest: { sha256: manifestDigest.slice(7) } }],
  predicate: {
    buildDefinition: {
      buildType: 'https://fibermap.example/buildtypes/amendment005-nonrelease/v1',
      externalParameters: { platform: args.get('platform'), sourceCommit: commit, sourceTree: tree,
        sourceSbomSha256: args.get('source-sbom-sha256'), runtimeSbomSha256: args.get('runtime-sbom-sha256'), releaseEligible: false },
      resolvedDependencies: [
        { uri: 'fibermap-current-source-input-manifest', digest: { sha256: args.get('source-manifest-sha256') } },
        { uri: 'pnpm-lock.yaml', digest: { sha256: args.get('lockfile-sha256') } },
        { uri: 'Containerfile', digest: { sha256: args.get('containerfile-sha256') } },
        { uri: 'fibermap-source-sbom', digest: { sha256: args.get('source-sbom-sha256') } },
        { uri: 'fibermap-runtime-sbom', digest: { sha256: args.get('runtime-sbom-sha256') } },
        { uri: 'oci-image-config', digest: { sha256: args.get('oci-config-digest') } },
      ],
    },
    runDetails: {
      builder: { id: builderId },
      metadata: { invocationId: `nonrelease-${process.pid}`, startedOn: new Date().toISOString(), finishedOn: new Date().toISOString() },
    },
  },
  'x-fibermap-candidate-status': 'UNTRUSTED TEST-ONLY; NOT RELEASE PROVENANCE; NO SIGNATURE',
};
await writeFile(resolve(args.get('output')), `${JSON.stringify(statement, null, 2)}\n`);
process.stdout.write('Wrote explicitly untrusted non-release candidate provenance.\n');
