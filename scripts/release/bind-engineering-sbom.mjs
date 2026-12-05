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
for (const key of ['input', 'output', 'manifest-digest', 'config-digest', 'source-manifest-sha256', 'source-archive-sha256']) {
  if (!options.has(key)) throw new Error(`missing --${key}`);
}
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const manifestDigest = options.get('manifest-digest');
if (!/^sha256:[a-f0-9]{64}$/.test(manifestDigest)) throw new Error('invalid OCI manifest digest');
for (const key of ['config-digest']) {
  if (!/^[a-f0-9]{64}$/.test(options.get(key))) throw new Error(`invalid --${key}`);
}
for (const key of ['source-manifest-sha256', 'source-archive-sha256']) {
  if (!/^[a-f0-9]{64}$/.test(options.get(key))) throw new Error(`invalid --${key}`);
}
const input = resolve(options.get('input'));
const output = resolve(options.get('output'));
const bytes = await readFile(input);
const bom = JSON.parse(bytes.toString('utf8'));
if (bom.bomFormat !== 'CycloneDX' || !Array.isArray(bom.components) || !Array.isArray(bom.dependencies)) {
  throw new Error('runtime SBOM is not a CycloneDX dependency graph');
}
bom.metadata ??= {};
bom.metadata.properties ??= [];
const properties = new Map(bom.metadata.properties.map((p) => [p.name, p.value]));
properties.set('fibermap:sbom-scope', 'runtime-image');
properties.set('fibermap:oci-manifest-digest', manifestDigest);
properties.set('fibermap:oci-config-digest', options.get('config-digest'));
properties.set('fibermap:source-manifest-sha256', options.get('source-manifest-sha256'));
properties.set('fibermap:source-archive-sha256', options.get('source-archive-sha256'));
bom.metadata.properties = [...properties.entries()].sort(([a], [b]) => a.localeCompare(b))
  .map(([name, value]) => ({ name, value }));
bom.metadata.component ??= { type: 'application', name: 'FiberMap', version: '0.1.0' };
bom.metadata.component.name ??= 'FiberMap';
bom.metadata.component.version ??= '0.1.0';
await writeFile(output, `${JSON.stringify(bom, null, 2)}\n`);
const outputBytes = await readFile(output);
process.stdout.write(`${JSON.stringify({
  output,
  sha256: sha256(outputBytes),
  manifestDigest,
  configDigest: options.get('config-digest'),
  componentCount: bom.components.length,
  dependencyEdgeCount: bom.dependencies.length,
}, null, 2)}\n`);
