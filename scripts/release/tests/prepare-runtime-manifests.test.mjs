import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';

const script = new URL('../prepare-runtime-manifests.mjs', import.meta.url).pathname;
const roots = [];

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'fibermap-runtime-manifests-'));
  roots.push(root);
  for (const dir of ['apps/api', 'apps/web', 'apps/worker', 'packages/contracts']) {
    await mkdir(join(root, dir), { recursive: true });
  }
  const files = {
    'package.json': { name: 'fibermap', version: '0.1.0', private: true, packageManager: 'pnpm@12.16.1', engines: { node: '>=24' }, scripts: { migrate: 'pnpm --filter api migrate', fiberctl: 'pnpm --filter api fiberctl', test: 'vitest' }, devDependencies: { vitest: '5.0.5' } },
    'apps/api/package.json': { name: '@fibermap/api', version: '0.1.0', private: true, type: 'module', scripts: { start: 'node dist/main.js', fiberctl: 'node dist/fiberctl.js', migrate: 'sh ../../scripts/migrate.sh', test: 'vitest' }, dependencies: { 'node-pg-migrate': '9.0.0', pg: '8.23.1', '@fibermap/contracts': 'workspace:*' }, devDependencies: { typescript: '6.0.3', vitest: '5.0.5' } },
    'apps/web/package.json': { name: '@fibermap/web', version: '0.1.0', private: true, type: 'module', scripts: { test: 'vitest' }, dependencies: { react: '19.3.1' }, devDependencies: { vite: '8.3.5' } },
    'apps/worker/package.json': { name: '@fibermap/worker', version: '0.1.0', private: true, type: 'module', scripts: { start: 'node dist/main.js', test: 'vitest' }, dependencies: { pg: '8.23.1', '@fibermap/contracts': 'workspace:*' }, devDependencies: { typescript: '6.0.3', vitest: '5.0.5' } },
    'packages/contracts/package.json': { name: '@fibermap/contracts', version: '0.1.0', private: true, type: 'module', main: './dist/index.js', types: './dist/index.d.ts', exports: { '.': { import: './dist/index.js', types: './dist/index.d.ts' } }, scripts: { build: 'tsc' }, devDependencies: { typescript: '6.0.3', vitest: '5.0.5' } },
  };
  await writeFile(join(root, 'pnpm-workspace.yaml'), 'packages:\n  - apps/*\n  - packages/*\n');
  for (const [path, contents] of Object.entries(files)) {
    await writeFile(join(root, path), `${JSON.stringify(contents, null, 2)}\n`);
  }
  return root;
}

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('production runtime manifest preparation', () => {
  it('preserves runtime command/dependency contracts and strips development/test metadata', async () => {
    const root = await fixture();
    const result = spawnSync(process.execPath, [script, '--root', root], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);

    const rootPkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
    const workspace = await readFile(join(root, 'pnpm-workspace.yaml'), 'utf8');
    const api = JSON.parse(await readFile(join(root, 'apps/api/package.json'), 'utf8'));
    const worker = JSON.parse(await readFile(join(root, 'apps/worker/package.json'), 'utf8'));
    const web = JSON.parse(await readFile(join(root, 'apps/web/package.json'), 'utf8'));
    const contracts = JSON.parse(await readFile(join(root, 'packages/contracts/package.json'), 'utf8'));

    assert.deepEqual(rootPkg.scripts, { migrate: 'sh scripts/migrate.sh', fiberctl: 'node apps/api/dist/fiberctl.js' });
    assert.equal(rootPkg.packageManager, undefined);
    assert.match(workspace, /^verifyDepsBeforeRun: false$/m);
    assert.deepEqual(api.scripts, { start: 'node dist/main.js', fiberctl: 'node dist/fiberctl.js', migrate: 'sh ../../scripts/migrate.sh' });
    assert.equal(api.dependencies['node-pg-migrate'], '9.0.0');
    assert.equal(api.dependencies.pg, '8.23.1');
    assert.deepEqual(worker.scripts, { start: 'node dist/main.js' });
    assert.equal(worker.dependencies.pg, '8.23.1');
    assert.equal(contracts.exports['.'].import, './dist/index.js');
    for (const pkg of [rootPkg, api, worker, contracts]) {
      assert.equal(pkg.devDependencies, undefined);
      assert.equal(JSON.stringify(pkg).includes('vitest'), false);
      assert.equal(JSON.stringify(pkg).includes('typescript'), false);
    }
    assert.equal(web.devDependencies.vite, '8.3.5');
    assert.equal(web.scripts.test, 'vitest');
  });

  it('fails closed if migrator production dependencies or command contract are missing', async () => {
    const root = await fixture();
    const apiPath = join(root, 'apps/api/package.json');
    const api = JSON.parse(await readFile(apiPath, 'utf8'));
    delete api.dependencies['node-pg-migrate'];
    await writeFile(apiPath, JSON.stringify(api));
    const result = spawnSync(process.execPath, [script, '--root', root], { encoding: 'utf8' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /migrator requires production node-pg-migrate and pg/);
  });
});
