#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';

const args = process.argv.slice(2);
const rootIndex = args.indexOf('--root');
if (rootIndex === -1 || !args[rootIndex + 1]) {
  process.stderr.write('Usage: prepare-runtime-manifests.mjs --root <workspace-root>\n');
  process.exit(2);
}

const root = resolve(args[rootIndex + 1]);
const manifestRules = new Map([
  ['package.json', {
    scripts: ['migrate', 'fiberctl'],
    fields: ['name', 'version', 'private', 'engines'],
  }],
  ['apps/api/package.json', {
    scripts: ['start', 'fiberctl', 'migrate'],
    fields: ['name', 'version', 'private', 'type', 'dependencies'],
  }],
  ['apps/worker/package.json', {
    scripts: ['start'],
    fields: ['name', 'version', 'private', 'type', 'dependencies'],
  }],
  ['packages/contracts/package.json', {
    scripts: [],
    fields: ['name', 'version', 'private', 'type', 'main', 'types', 'exports'],
  }],
]);

const requiredScripts = new Map([
  ['package.json', ['migrate', 'fiberctl']],
  ['apps/api/package.json', ['start', 'fiberctl', 'migrate']],
  ['apps/worker/package.json', ['start']],
]);
const runtimeScriptValues = new Map([
  ['package.json', {
    migrate: 'sh scripts/migrate.sh',
    fiberctl: 'node apps/api/dist/fiberctl.js',
  }],
]);

for (const [relativePath, rule] of manifestRules) {
  const path = resolve(root, relativePath);
  const source = JSON.parse(await readFile(path, 'utf8'));
  for (const name of requiredScripts.get(relativePath) ?? []) {
    if (typeof source.scripts?.[name] !== 'string') {
      throw new Error(`${relativePath}: required runtime script ${name} is missing`);
    }
  }
  if (relativePath === 'apps/api/package.json' &&
      (!source.dependencies?.['node-pg-migrate'] || !source.dependencies?.pg)) {
    throw new Error('apps/api/package.json: migrator requires production node-pg-migrate and pg dependencies');
  }
  const runtime = Object.fromEntries(rule.fields
    .filter((field) => source[field] !== undefined)
    .map((field) => [field, source[field]]));
  const scripts = Object.fromEntries(rule.scripts
    .filter((name) => source.scripts?.[name] !== undefined)
    .map((name) => [name, runtimeScriptValues.get(relativePath)?.[name] ?? source.scripts[name]]));
  if (Object.keys(scripts).length > 0) runtime.scripts = scripts;
  if (runtime.dependencies) {
    for (const [name, version] of Object.entries(runtime.dependencies)) {
      if (typeof version !== 'string' || version.length === 0) {
        throw new Error(`${relativePath}: invalid runtime dependency ${name}`);
      }
    }
  }
  await writeFile(path, `${JSON.stringify(runtime, null, 2)}\n`, { mode: 0o644 });
}

// Build-stage pnpm uses this setting for SBOM generation after the runtime
// manifests and dependency graph have been pruned. The final image does not
// ship a package manager or lockfile; runtime dependency installation is forbidden.
const workspacePath = resolve(root, 'pnpm-workspace.yaml');
let workspace = await readFile(workspacePath, 'utf8');
if (/^verifyDepsBeforeRun\s*:/m.test(workspace)) {
  workspace = workspace.replace(/^verifyDepsBeforeRun\s*:.*$/m, 'verifyDepsBeforeRun: false');
} else {
  workspace = `${workspace.trimEnd()}\nverifyDepsBeforeRun: false\n`;
}
await writeFile(workspacePath, workspace, { mode: 0o644 });

process.stdout.write(`Prepared ${manifestRules.size} minimal runtime package manifests.\n`);
