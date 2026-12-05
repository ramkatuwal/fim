import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, readlink, symlink, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, it } from 'node:test';
import { assembleRuntimeRoot, RUNTIME_OS_PACKAGES } from '../create-runtime-rootfs.mjs';

const temporaryRoots = [];
const packageFixtures = {
  dash: { depends: ['debianutils', 'libc6'], files: ['/bin', '/bin/dash', '/bin/sh', '/usr/share/doc/dash/README.Debian'] },
  debianutils: { depends: ['libc6'], files: ['/usr/bin', '/usr/bin/run-parts'] },
  'gcc-14-base': { depends: [], files: ['/usr/lib/gcc-14-base'] },
  libc6: { depends: ['libgcc-s1'], files: ['/lib', '/lib/x86_64-linux-gnu', '/lib/x86_64-linux-gnu/libc.so.6'] },
  'libgcc-s1': { depends: ['gcc-14-base', 'libc6'], files: ['/lib/x86_64-linux-gnu/libgcc_s.so.1'] },
  'libstdc++6': { depends: ['gcc-14-base', 'libc6', 'libgcc-s1'], files: ['/usr/lib/x86_64-linux-gnu/libstdc++.so.6'] },
};

async function fixture() {
  const root = await mkdtemp(join(tmpdir(), 'fibermap-runtime-rootfs-'));
  temporaryRoots.push(root);
  const source = join(root, 'source');
  const output = join(root, 'output');
  const write = async (absolutePath, content) => {
    const target = join(source, absolutePath.slice(1));
    await mkdir(join(target, '..'), { recursive: true });
    await writeFile(target, content);
  };
  await write('/usr/lib/os-release', 'ID=debian\nVERSION_ID="13"\n');
  await mkdir(join(source, 'etc'), { recursive: true });
  await mkdir(join(source, 'usr/lib64'), { recursive: true });
  await symlink('usr/lib64', join(source, 'lib64'));
  await symlink('../usr/lib/os-release', join(source, 'etc/os-release'));
  await write('/etc/debian_version', '13.8\n');
  await write('/etc/nsswitch.conf', 'passwd: files\nhosts: files dns\n');
  await write('/usr/local/bin/node', 'node-fixture');
  await write('/usr/local/bin/docker-entrypoint.sh', '#!/bin/sh\nexec "$@"\n');
  await write('/etc/passwd', 'root:x:0:0:root:/root:/bin/sh\nnode:x:1000:1000:Node:/home/node:/bin/bash\n');
  await write('/etc/group', 'root:x:0:\nnode:x:1000:\n');

  for (const name of RUNTIME_OS_PACKAGES) {
    const entry = packageFixtures[name];
    for (const absolutePath of entry.files) {
      if (absolutePath === '/bin' || absolutePath === '/lib' || absolutePath === '/lib/x86_64-linux-gnu' || absolutePath === '/usr/bin') {
        await mkdir(join(source, absolutePath.slice(1)), { recursive: true });
      } else if (absolutePath === '/bin/sh') {
        await symlink('dash', join(source, 'bin/sh'));
      } else if (absolutePath === '/usr/share/doc/dash/README.Debian') {
        continue;
      } else {
        await write(absolutePath, `${name}:${absolutePath}\n`);
      }
    }
  }

  const query = {
    async status(name) {
      const entry = packageFixtures[name];
      if (!entry) throw new Error(`package ${name} is absent`);
      const dependencies = entry.depends.length ? `Depends: ${entry.depends.join(', ')}\n` : '';
      return `Package: ${name}\nStatus: install ok installed\nVersion: 1.0-${name}\nSource: ${name}\nArchitecture: amd64\n${dependencies}`;
    },
    async files(name) {
      return packageFixtures[name]?.files ?? [];
    },
  };
  return { source, output, query };
}

afterEach(async () => {
  await Promise.all(temporaryRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('curated runtime root filesystem assembly', () => {
  it('copies only the declared complete package closure and records its package/file identity', async () => {
    const { source, output, query } = await fixture();
    const result = await assembleRuntimeRoot({ sourceRoot: source, outputRoot: output, query });
    const status = await readFile(join(output, 'var/lib/dpkg/status'), 'utf8');
    const inventory = JSON.parse(await readFile(join(output, 'usr/share/fibermap/runtime-os-inventory.json'), 'utf8'));

    assert.deepEqual(result.packageNames, [...RUNTIME_OS_PACKAGES].sort());
    assert.equal(inventory.packages.length, RUNTIME_OS_PACKAGES.length);
    assert.equal(inventory.files.some((file) => file.path === '/bin/dash'), true);
    assert.equal(inventory.files.some((file) => file.path === '/usr/local/bin/node' && file.package === 'node-base-runtime-asset'), true);
    assert.deepEqual(inventory.omittedOptionalFiles, [{
      path: '/usr/share/doc/dash/README.Debian',
      package: 'dash',
      reason: 'listed by dpkg-query but absent from the source filesystem',
    }]);
    assert.match(status, /Package: libc6/);
    assert.doesNotMatch(status, /Package: util-linux/);
    assert.equal(await readlink(join(output, 'etc/os-release')), '../usr/lib/os-release');
    assert.equal(await readlink(join(output, 'bin/sh')), 'dash');
    assert.match(await readFile(join(output, 'etc/passwd'), 'utf8'), /node:x:1000:1000:Node:\/home\/node:\/bin\/sh/);
  });

  it('fails closed if the runtime package list omits a required dependency', async () => {
    const { source, output, query } = await fixture();
    await assert.rejects(assembleRuntimeRoot({ sourceRoot: source, outputRoot: output, packages: ['libstdc++6'], query }), /unfulfilled dependency/);
  });

  it('rejects package file paths that traverse outside the source root', async () => {
    const { source, output, query } = await fixture();
    const unsafeQuery = { ...query, async files(name) { return name === 'dash' ? ['/../etc/passwd'] : query.files(name); } };
    await assert.rejects(assembleRuntimeRoot({ sourceRoot: source, outputRoot: output, query: unsafeQuery }), /invalid absolute runtime path/);
  });

  it('does not ignore missing runtime binaries or libraries as optional package data', async () => {
    const { source, output, query } = await fixture();
    const incompleteQuery = { ...query, async files(name) { return name === 'dash' ? ['/bin/dash.missing'] : query.files(name); } };
    await assert.rejects(assembleRuntimeRoot({ sourceRoot: source, outputRoot: output, query: incompleteQuery }), { code: 'ENOENT' });
  });
});
