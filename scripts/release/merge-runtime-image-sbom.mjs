#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const digest = (value) => createHash('sha256').update(value).digest('hex');
const encode = (value) => encodeURIComponent(String(value));
const componentMap = (bom) => new Map(bom.components.map((component) => [component['bom-ref'], component]));

export function mergeRuntimeImageSbom(runtimeBom, inventory, inventorySha256) {
  if (runtimeBom?.bomFormat !== 'CycloneDX' || !Array.isArray(runtimeBom.components) || !Array.isArray(runtimeBom.dependencies)) {
    throw new Error('runtime dependency SBOM is not a CycloneDX graph');
  }
  if (inventory?.schema !== 'fibermap-runtime-rootfs-inventory/v1' ||
      !Array.isArray(inventory.packages) || !Array.isArray(inventory.files) ||
      !inventory.os?.version || !inventory.imageAssets?.nodeRuntime?.version) {
    throw new Error('runtime OS inventory is incomplete or unsupported');
  }
  if (!/^[a-f0-9]{64}$/.test(inventorySha256)) throw new Error('invalid runtime OS inventory SHA-256');

  const bom = structuredClone(runtimeBom);
  const components = componentMap(bom);
  const dependencies = new Map(bom.dependencies.map((edge) => [edge.ref, new Set(edge.dependsOn ?? [])]));
  const packageRefs = new Map();
  const insertComponent = (component) => {
    const previous = components.get(component['bom-ref']);
    if (previous && (previous.version !== component.version || previous.name !== component.name)) {
      throw new Error(`runtime component identity collision: ${component['bom-ref']}`);
    }
    components.set(component['bom-ref'], previous ?? component);
    return component['bom-ref'];
  };
  const addDependency = (ref, dependency) => {
    if (!dependencies.has(ref)) dependencies.set(ref, new Set());
    dependencies.get(ref).add(dependency);
  };

  for (const packageRecord of inventory.packages) {
    if (!packageRecord.name || !packageRecord.version || !packageRecord.architecture || !packageRecord.status?.includes('installed')) {
      throw new Error('runtime OS package inventory contains an invalid package record');
    }
    const purl = `pkg:deb/debian/${encode(packageRecord.name)}@${encode(packageRecord.version)}?arch=${encode(packageRecord.architecture)}&distro=debian-${encode(inventory.os.version)}`;
    const ref = insertComponent({
      type: 'operating-system',
      name: packageRecord.name,
      version: packageRecord.version,
      'bom-ref': purl,
      purl,
      scope: 'required',
      properties: [
        { name: 'fibermap:debian-source-package', value: packageRecord.source },
        { name: 'fibermap:runtime-rootfs-inventory-sha256', value: inventorySha256 },
      ],
    });
    packageRefs.set(packageRecord.name, ref);
  }

  const nodeInfo = inventory.imageAssets.nodeRuntime;
  const nodeRef = insertComponent({
    type: 'application',
    name: 'Node.js runtime',
    version: nodeInfo.version,
    'bom-ref': `pkg:generic/nodejs@${encode(nodeInfo.version)}`,
    purl: `pkg:generic/nodejs@${encode(nodeInfo.version)}`,
    hashes: [{ alg: 'SHA-256', content: nodeInfo.binarySha256 }],
    properties: [
      { name: 'fibermap:runtime-path', value: nodeInfo.binaryPath },
      { name: 'fibermap:runtime-rootfs-inventory-sha256', value: inventorySha256 },
    ],
  });
  for (const [name, version] of Object.entries(nodeInfo.bundledComponents)) {
    const purl = `pkg:generic/${encode(name)}@${encode(version)}`;
    const ref = insertComponent({
      type: 'library', name, version, 'bom-ref': purl, purl,
      properties: [
        { name: 'fibermap:bundled-by', value: `Node.js ${nodeInfo.version}` },
        { name: 'fibermap:runtime-rootfs-inventory-sha256', value: inventorySha256 },
      ],
    });
    addDependency(nodeRef, ref);
  }
  for (const name of ['libc6', 'libgcc-s1', 'libstdc++6']) {
    const ref = packageRefs.get(name);
    if (!ref) throw new Error(`runtime OS inventory is missing Node ABI dependency ${name}`);
    addDependency(nodeRef, ref);
  }

  for (const packageRecord of inventory.packages) {
    const ref = packageRefs.get(packageRecord.name);
    for (const dependencyName of packageRecord.depends ?? []) {
      const dependencyRef = packageRefs.get(dependencyName);
      if (!dependencyRef) throw new Error(`runtime OS dependency ${packageRecord.name} -> ${dependencyName} is absent from inventory`);
      addDependency(ref, dependencyRef);
    }
  }
  for (const component of components.values()) {
    if (component.type === 'application' && /^@fibermap\/(?:api|worker)$/.test(component.name)) addDependency(component['bom-ref'], nodeRef);
  }

  bom.components = [...components.values()].sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']));
  bom.dependencies = [...dependencies.entries()].map(([ref, refs]) => ({ ref, dependsOn: [...refs].sort() }))
    .sort((a, b) => a.ref.localeCompare(b.ref));
  const fingerprint = digest(JSON.stringify(bom.components));
  bom.serialNumber = `urn:uuid:${fingerprint.slice(0, 8)}-${fingerprint.slice(8, 12)}-5${fingerprint.slice(13, 16)}-a${fingerprint.slice(17, 20)}-${fingerprint.slice(20, 32)}`;
  bom.version = Number.isInteger(bom.version) ? bom.version + 1 : 1;
  bom.metadata ??= {};
  bom.metadata.properties ??= [];
  const properties = new Map(bom.metadata.properties.map(({ name, value }) => [name, value]));
  properties.set('fibermap:sbom-scope', 'runtime-image-complete');
  properties.set('fibermap:os-release', `${inventory.os.family}-${inventory.os.version}`);
  properties.set('fibermap:runtime-os-inventory-sha256', inventorySha256);
  bom.metadata.properties = [...properties.entries()].sort(([a], [b]) => a.localeCompare(b))
    .map(([name, value]) => ({ name, value }));
  return bom;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const options = new Map();
    const argv = process.argv.slice(2);
    for (let i = 0; i < argv.length; i += 2) {
      if (!argv[i]?.startsWith('--') || !argv[i + 1]) throw new Error('arguments must be --name value pairs');
      options.set(argv[i].slice(2), argv[i + 1]);
    }
    for (const key of ['runtime-sbom', 'os-inventory', 'output']) if (!options.has(key)) throw new Error(`missing --${key}`);
    const runtimeBytes = await readFile(resolve(options.get('runtime-sbom')));
    const inventoryBytes = await readFile(resolve(options.get('os-inventory')));
    const bom = mergeRuntimeImageSbom(JSON.parse(runtimeBytes), JSON.parse(inventoryBytes), digest(inventoryBytes));
    const output = resolve(options.get('output'));
    await writeFile(output, `${JSON.stringify(bom, null, 2)}\n`);
    process.stdout.write(`${JSON.stringify({
      output,
      sha256: digest(await readFile(output)),
      componentCount: bom.components.length,
      dependencyEdgeCount: bom.dependencies.length,
      runtimeOsInventorySha256: digest(inventoryBytes),
      osPackages: bom.components.filter((component) => component.type === 'operating-system').length,
    }, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`runtime image SBOM merge failed: ${error.stack ?? error.message}\n`);
    process.exitCode = 1;
  }
}
