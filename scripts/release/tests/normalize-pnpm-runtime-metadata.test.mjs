import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';

const script = new URL('../normalize-pnpm-runtime-metadata.mjs', import.meta.url).pathname;
const roots = [];

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'fibermap-pnpm-runtime-metadata-'));
  roots.push(root);
  await mkdir(join(root, 'node_modules/.pnpm'), { recursive: true });
  for (const path of [
    'node_modules/.modules.yaml',
    'node_modules/.pnpm-workspace-state-v1.json',
    'node_modules/.pnpm/lock.yaml',
  ]) {
    await writeFile(join(root, path), 'build-only metadata');
  }
  await writeFile(join(root, 'node_modules/.pnpm/example-runtime-file'), 'runtime dependency');
  return root;
}

afterEach(async () => {
  await Promise.all(roots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('runtime package-manager metadata normalization', () => {
  it('removes volatile pnpm state without altering installed runtime packages', async () => {
    const root = await fixture();
    const result = spawnSync(process.execPath, [script, '--root', root], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    for (const path of [
      'node_modules/.modules.yaml',
      'node_modules/.pnpm-workspace-state-v1.json',
      'node_modules/.pnpm/lock.yaml',
    ]) {
      await assert.rejects(readFile(join(root, path)));
    }
    assert.equal(
      await readFile(join(root, 'node_modules/.pnpm/example-runtime-file'), 'utf8'),
      'runtime dependency',
    );
  });

  it('fails closed when expected pnpm build metadata is absent', async () => {
    const root = await fixture();
    await rm(join(root, 'node_modules/.modules.yaml'));
    const result = spawnSync(process.execPath, [script, '--root', root], { encoding: 'utf8' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Expected build-only pnpm metadata is missing/);
  });
});
