#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

function option(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? fallback : process.argv[i + 1];
}

const root = resolve(option('root', process.cwd()));
const modules = resolve(option('modules', join(root, 'node_modules')));
const scope = option('scope', 'source');
const output = option('output', '');
const imageManifestDigest = option('image-manifest-digest', '');
const imageConfigDigest = option('image-config-digest', '');
const sourceManifestSha256 = option('source-manifest-sha256', '');
if (!['source', 'runtime'].includes(scope) || !output) {
  process.stderr.write('Usage: generate-sbom.mjs --scope source|runtime --output <file> [--root <dir>] [--modules <dir>]\n');
  process.exit(2);
}
if (sourceManifestSha256 && !/^[a-f0-9]{64}$/.test(sourceManifestSha256)) throw new Error('invalid source manifest SHA-256');
if (imageManifestDigest && !/^sha256:[a-f0-9]{64}$/.test(imageManifestDigest)) throw new Error('invalid OCI manifest digest');
if (imageConfigDigest && !/^sha256:[a-f0-9]{64}$/.test(imageConfigDigest)) throw new Error('invalid OCI config digest');

const depRoles = new Map();
for (const manifestPath of [
  'package.json', 'apps/api/package.json', 'apps/web/package.json',
  'apps/worker/package.json', 'packages/contracts/package.json',
]) {
  try {
    const pkg = JSON.parse(await readFile(join(root, manifestPath), 'utf8'));
    for (const name of Object.keys(pkg.dependencies ?? {})) depRoles.set(name, 'required');
    for (const name of Object.keys(pkg.optionalDependencies ?? {})) depRoles.set(name, 'optional');
    for (const name of Object.keys(pkg.devDependencies ?? {})) {
      if (!depRoles.has(name)) depRoles.set(name, 'optional');
    }
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

const packageManifests = [];
async function inspectPackageDir(packageDir) {
  const manifestPath = join(packageDir, 'package.json');
  try {
    const pkg = JSON.parse(await readFile(manifestPath, 'utf8'));
    if (typeof pkg.name === 'string' && typeof pkg.version === 'string') packageManifests.push(pkg);
  } catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  }
}

// pnpm's virtual store is the installed dependency closure. Do not traverse
// symlinks, host paths, caches, or files outside this root.
const store = join(modules, '.pnpm');
for (const item of await readdir(store, { withFileTypes: true })) {
  if (!item.isDirectory() || item.isSymbolicLink()) continue;
  const packageNodeModules = join(store, item.name, 'node_modules');
  let children;
  try { children = await readdir(packageNodeModules, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') continue; throw error; }
  for (const child of children) {
    if (child.isSymbolicLink()) continue;
    if (child.name.startsWith('@') && child.isDirectory()) {
      for (const scoped of await readdir(join(packageNodeModules, child.name), { withFileTypes: true })) {
        if (scoped.isDirectory() && !scoped.isSymbolicLink()) {
          await inspectPackageDir(join(packageNodeModules, child.name, scoped.name));
        }
      }
    } else if (child.isDirectory()) {
      await inspectPackageDir(join(packageNodeModules, child.name));
    }
  }
}

const purlName = (name) => name.startsWith('@')
  ? `%40${name.slice(1).replace('/', '/')}`
  : encodeURIComponent(name);
const componentsByRef = new Map();
for (const pkg of packageManifests) {
  const bomRef = `pkg:npm/${purlName(pkg.name)}@${encodeURIComponent(pkg.version)}`;
  const license = typeof pkg.license === 'string' ? pkg.license : undefined;
  const component = {
    type: 'library', name: pkg.name, version: pkg.version, 'bom-ref': bomRef,
    purl: bomRef, scope: scope === 'runtime' ? 'required' : (depRoles.get(pkg.name) ?? 'required'),
  };
  if (license) component.licenses = [{ license: { id: license } }];
  componentsByRef.set(bomRef, component);
}

const firstParty = [];
for (const manifestPath of ['package.json', 'apps/api/package.json', 'apps/web/package.json', 'apps/worker/package.json', 'packages/contracts/package.json']) {
  try {
    const pkg = JSON.parse(await readFile(join(root, manifestPath), 'utf8'));
    if (pkg.name && pkg.version) {
      const ref = `pkg:npm/${purlName(pkg.name)}@${encodeURIComponent(pkg.version)}`;
      firstParty.push({ type: 'application', name: pkg.name, version: pkg.version, 'bom-ref': ref, purl: ref });
    }
  } catch (error) { if (error.code !== 'ENOENT') throw error; }
}
const components = [...firstParty, ...componentsByRef.values()]
  .sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']));
const listArgs = ['list', '--recursive', '--json', '--depth', 'Infinity'];
if (scope === 'runtime') {
  listArgs.push('--prod', '--filter', '@fibermap/api...', '--filter', '@fibermap/worker...', '--filter', '@fibermap/contracts');
}
const listed = spawnSync('pnpm', listArgs, { cwd: root, encoding: 'utf8', env: { ...process.env, CI: 'true' } });
if (listed.status !== 0) throw new Error(`pnpm list failed while producing SBOM: ${listed.stderr || listed.stdout}`);
const projects = JSON.parse(listed.stdout);
const workspaceVersions = new Map(projects.filter((p) => p.name && p.version).map((p) => [p.name, p.version]));
const edges = new Map();
const resolvedRefs = new Set(components.map((c) => c['bom-ref']));
function dependencyRef(name, value) {
  let version = value?.version ?? 'unknown';
  if (String(version).startsWith('link:')) version = workspaceVersions.get(name) ?? 'workspace';
  return `pkg:npm/${purlName(name)}@${encodeURIComponent(String(version))}`;
}
function visitProject(project) {
  const ownerRef = `pkg:npm/${purlName(project.name)}@${encodeURIComponent(project.version)}`;
  if (!resolvedRefs.has(ownerRef)) {
    components.push({ type: 'application', name: project.name, version: project.version, 'bom-ref': ownerRef, purl: ownerRef });
    resolvedRefs.add(ownerRef);
  }
  if (!edges.has(ownerRef)) edges.set(ownerRef, new Set());
  for (const section of ['dependencies', 'optionalDependencies', ...(scope === 'source' ? ['devDependencies'] : [])]) {
    for (const [name, value] of Object.entries(project[section] ?? {})) {
      const ref = dependencyRef(name, value);
      if (!resolvedRefs.has(ref) && value?.version && !String(value.version).startsWith('link:')) {
        components.push({ type: 'library', name, version: String(value.version), 'bom-ref': ref, purl: ref,
          scope: section === 'devDependencies' ? 'optional' : 'required' });
        resolvedRefs.add(ref);
      }
      edges.get(ownerRef).add(ref);
      visitDependency(name, value, ref);
    }
  }
}
function visitDependency(name, value, ownerRef) {
  if (!value || typeof value !== 'object') return;
  if (!edges.has(ownerRef)) edges.set(ownerRef, new Set());
  for (const section of ['dependencies', 'optionalDependencies', ...(scope === 'source' ? ['devDependencies'] : [])]) {
    for (const [childName, child] of Object.entries(value[section] ?? {})) {
      const ref = dependencyRef(childName, child);
      if (!resolvedRefs.has(ref) && child?.version && !String(child.version).startsWith('link:')) {
        components.push({ type: 'library', name: childName, version: String(child.version), 'bom-ref': ref, purl: ref,
          scope: section === 'devDependencies' ? 'optional' : 'required' });
        resolvedRefs.add(ref);
      }
      edges.get(ownerRef).add(ref);
      visitDependency(childName, child, ref);
    }
  }
}
for (const project of projects) visitProject(project);
const componentMap = new Map();
for (const component of components) {
  if (!componentMap.has(component['bom-ref'])) componentMap.set(component['bom-ref'], component);
}
const uniqueComponents = [...componentMap.values()].sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']));
const dependencies = [...edges.entries()].map(([ref, refs]) => ({ ref, dependsOn: [...refs].sort() }))
  .sort((a, b) => a.ref.localeCompare(b.ref));
const fingerprint = createHash('sha256').update(JSON.stringify(uniqueComponents)).digest('hex');
const uuid = `${fingerprint.slice(0, 8)}-${fingerprint.slice(8, 12)}-5${fingerprint.slice(13, 16)}-a${fingerprint.slice(17, 20)}-${fingerprint.slice(20, 32)}`;
const sbom = {
  bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: `urn:uuid:${uuid}`, version: 1,
  metadata: {
    component: { type: 'application', name: 'FiberMap', version: '0.1.0' },
    properties: [
      { name: 'fibermap:sbom-scope', value: scope },
      { name: 'fibermap:package-manager', value: 'pnpm@12.16.1' },
      { name: 'fibermap:production-only', value: String(scope === 'runtime') },
      ...(imageManifestDigest ? [{ name: 'fibermap:oci-manifest-digest', value: imageManifestDigest }] : []),
      ...(imageConfigDigest ? [{ name: 'fibermap:oci-config-digest', value: imageConfigDigest }] : []),
      ...(sourceManifestSha256 ? [{ name: 'fibermap:source-manifest-sha256', value: sourceManifestSha256 }] : []),
    ],
  },
  components: uniqueComponents,
  dependencies,
};
await writeFile(resolve(output), `${JSON.stringify(sbom, null, 2)}\n`);
process.stdout.write(`${JSON.stringify({ scope, componentCount: components.length, serialNumber: sbom.serialNumber, output: resolve(output) })}\n`);
