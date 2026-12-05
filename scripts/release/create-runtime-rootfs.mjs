#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { builtinModules } from 'node:module';
import { rootCertificates } from 'node:tls';
import { execFileSync } from 'node:child_process';
import { lstat, mkdir, readFile, readlink, symlink, writeFile, copyFile, chmod, chown } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

export const RUNTIME_OS_PACKAGES = Object.freeze([
  'dash',
  'debianutils',
  'gcc-14-base',
  'libc6',
  'libgcc-s1',
  'libstdc++6',
]);

const RUNTIME_ASSETS = Object.freeze([
  '/etc/debian_version',
  '/etc/os-release',
  '/bin',
  '/lib64',
  '/usr/lib/os-release',
  '/usr/local/bin/docker-entrypoint.sh',
  '/usr/local/bin/node',
]);

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const within = (root, candidate) => {
  const rel = relative(resolve(root), resolve(candidate));
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
};

function parseOptions(argv) {
  const options = new Map();
  for (let i = 0; i < argv.length; i += 2) {
    if (!argv[i]?.startsWith('--') || !argv[i + 1]) throw new Error('arguments must be --name value pairs');
    const key = argv[i].slice(2);
    if (options.has(key)) throw new Error(`duplicate --${key}`);
    options.set(key, argv[i + 1]);
  }
  for (const key of ['source-root', 'output-root']) if (!options.has(key)) throw new Error(`missing --${key}`);
  return options;
}

function packageFields(status) {
  const fields = new Map();
  for (const line of status.split(/\r?\n/)) {
    if (!line || line.startsWith(' ') || line.startsWith('\t')) continue;
    const colon = line.indexOf(':');
    if (colon > 0) fields.set(line.slice(0, colon), line.slice(colon + 1).trim());
  }
  return fields;
}

function dependenciesOf(fields) {
  return ['Pre-Depends', 'Depends'].flatMap((field) => (fields.get(field) ?? '').split(','))
    .map((dependency) => dependency.split('|')[0].trim().replace(/\s*\(.*$/, '').replace(/:[a-z0-9-]+$/, ''))
    .filter(Boolean);
}

async function makeParents(sourceRoot, outputRoot, absolutePath) {
  const relativePath = absolutePath.replace(/^\/+/, '');
  const parts = relativePath.split('/').filter(Boolean);
  let sourcePath = resolve(sourceRoot);
  let outputPath = resolve(outputRoot);
  for (const part of parts.slice(0, -1)) {
    sourcePath = join(sourcePath, part);
    outputPath = join(outputPath, part);
    if (!within(outputRoot, outputPath)) throw new Error(`rootfs path escapes output: ${absolutePath}`);
    let sourceStat;
    try { sourceStat = await lstat(sourcePath); } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await mkdir(outputPath, { recursive: true, mode: 0o755 });
      continue;
    }
    if (sourceStat.isSymbolicLink()) {
      const target = await readlink(sourcePath);
      try {
        const outputStat = await lstat(outputPath);
        if (!outputStat.isSymbolicLink() || await readlink(outputPath) !== target) {
          throw new Error(`runtime rootfs parent collision at ${outputPath}`);
        }
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        await mkdir(dirname(outputPath), { recursive: true, mode: 0o755 });
        await symlink(target, outputPath);
      }
    } else if (sourceStat.isDirectory()) {
      await mkdir(outputPath, { recursive: true, mode: sourceStat.mode & 0o777 });
      await chmod(outputPath, sourceStat.mode & 0o777);
      await chown(outputPath, sourceStat.uid, sourceStat.gid);
    } else {
      throw new Error(`non-directory parent in package path: ${sourcePath}`);
    }
  }
}

async function copyRuntimePath(sourceRoot, outputRoot, absolutePath, owner, records) {
  if (!isAbsolute(absolutePath) || absolutePath.includes('\0') || absolutePath.split('/').includes('..')) {
    throw new Error(`invalid absolute runtime path: ${absolutePath}`);
  }
  const sourcePath = resolve(sourceRoot, `.${absolutePath}`);
  if (!within(sourceRoot, sourcePath)) throw new Error(`source path escapes root: ${absolutePath}`);
  const outputPath = resolve(outputRoot, `.${absolutePath}`);
  if (!within(outputRoot, outputPath)) throw new Error(`output path escapes root: ${absolutePath}`);
  await makeParents(sourceRoot, outputRoot, absolutePath);
  const sourceStat = await lstat(sourcePath);
  if (sourceStat.isDirectory()) {
    await mkdir(outputPath, { recursive: true, mode: sourceStat.mode & 0o777 });
    await chmod(outputPath, sourceStat.mode & 0o777);
    await chown(outputPath, sourceStat.uid, sourceStat.gid);
    return;
  }
  if (sourceStat.isSymbolicLink()) {
    const target = await readlink(sourcePath);
    try {
      const existing = await lstat(outputPath);
      if (!existing.isSymbolicLink() || await readlink(outputPath) !== target) {
        throw new Error(`runtime rootfs path collision at ${absolutePath}`);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await symlink(target, outputPath);
    }
    records.push({ path: absolutePath, type: 'symlink', target, package: owner });
    return;
  }
  if (!sourceStat.isFile()) throw new Error(`unsupported special file in runtime package: ${absolutePath}`);
  try {
    const existing = await lstat(outputPath);
    if (!existing.isFile()) throw new Error(`runtime rootfs path collision at ${absolutePath}`);
    const [a, b] = await Promise.all([readFile(sourcePath), readFile(outputPath)]);
    if (!a.equals(b)) throw new Error(`different package payloads claim ${absolutePath}`);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    await copyFile(sourcePath, outputPath);
    await chmod(outputPath, sourceStat.mode & 0o7777);
    await chown(outputPath, sourceStat.uid, sourceStat.gid);
  }
  records.push({
    path: absolutePath,
    type: 'file',
    mode: `0${(sourceStat.mode & 0o7777).toString(8)}`,
    uid: sourceStat.uid,
    gid: sourceStat.gid,
    sha256: sha256(await readFile(sourcePath)),
    package: owner,
  });
}

export async function assembleRuntimeRoot({ sourceRoot, outputRoot, packages = RUNTIME_OS_PACKAGES, query }) {
  const source = resolve(sourceRoot);
  const output = resolve(outputRoot);
  if (source === output || within(output, source)) {
    throw new Error('output root must not contain or replace the source root');
  }
  if (!query?.status || !query?.files) throw new Error('dpkg-query status/files provider is required');
  await mkdir(output, { recursive: true });

  const statuses = new Map();
  for (const name of [...new Set(packages)].sort()) {
    const status = await query.status(name);
    const fields = packageFields(status);
    if (fields.get('Status') !== 'install ok installed' || !fields.get('Version')) {
      throw new Error(`runtime package ${name} is not installed with a versioned status`);
    }
    if (fields.get('Package') !== name && fields.get('Package')?.split(':')[0] !== name) {
      throw new Error(`dpkg status name mismatch for ${name}`);
    }
    statuses.set(name, { status: status.trim(), fields });
  }

  const names = new Set(statuses.keys());
  for (const [name, entry] of statuses) {
    for (const dependency of dependenciesOf(entry.fields)) {
      if (!names.has(dependency)) throw new Error(`runtime package ${name} has unfulfilled dependency ${dependency}`);
    }
  }

  const records = [];
  const omittedOptionalFiles = [];
  for (const [name] of statuses) {
    const paths = await query.files(name);
    if (!paths.length) throw new Error(`runtime package ${name} has an empty file list`);
    for (const file of paths) {
      try {
        await copyRuntimePath(source, output, file, name, records);
      } catch (error) {
        const optionalDocumentation = /^\/usr\/share\/(?:doc|man|info|lintian)\//.test(file);
        if (error.code !== 'ENOENT' || !optionalDocumentation) throw error;
        omittedOptionalFiles.push({ path: file, package: name, reason: 'listed by dpkg-query but absent from the source filesystem' });
      }
    }
  }
  for (const asset of RUNTIME_ASSETS) await copyRuntimePath(source, output, asset, 'node-base-runtime-asset', records);

  const sourcePasswd = (await readFile(join(source, 'etc/passwd'), 'utf8')).split(/\r?\n/);
  const sourceGroups = (await readFile(join(source, 'etc/group'), 'utf8')).split(/\r?\n/);
  const nodeUser = sourcePasswd.find((line) => line.startsWith('node:'))?.split(':');
  if (!nodeUser || nodeUser.length < 7) throw new Error('pinned Node base image has no node user record');
  const [name, , uid, gid, gecos, home] = nodeUser;
  const nodeGroup = sourceGroups.map((line) => line.split(':')).find((line) => line[2] === gid);
  if (!nodeGroup) throw new Error(`node primary group ${gid} is missing`);

  const generated = [
    ['/etc/passwd', `root:x:0:0:root:/root:/bin/sh\n${name}:x:${uid}:${gid}:${gecos}:${home}:/bin/sh\n`, 0o644, 0, 0],
    ['/etc/group', `root:x:0:\n${nodeGroup[0]}:x:${gid}:\n`, 0o644, 0, 0],
    ['/etc/nsswitch.conf', 'passwd: files\ngroup: files\nshadow: files\nhosts: files dns\nnetworks: files\nprotocols: files\nservices: files\nethers: files\nrpc: files\n', 0o644, 0, 0],
  ];
  for (const [absolutePath, content, mode, uidValue, gidValue] of generated) {
    const destination = resolve(output, `.${absolutePath}`);
    await mkdir(dirname(destination), { recursive: true, mode: 0o755 });
    await writeFile(destination, content, { mode });
    await chmod(destination, mode);
    await chown(destination, uidValue, gidValue);
    records.push({ path: absolutePath, type: 'file', sha256: sha256(Buffer.from(content)), mode: `0${mode.toString(8)}`, uid: uidValue, gid: gidValue, package: 'fibermap-runtime-rootfs-policy' });
  }

  for (const [directory, mode, uidValue, gidValue] of [
    ['/tmp', 0o1777, 0, 0], ['/var/tmp', 0o1777, 0, 0], ['/run', 0o755, 0, 0],
    ['/proc', 0o555, 0, 0], ['/dev', 0o755, 0, 0], ['/sys', 0o555, 0, 0],
    ['/root', 0o700, 0, 0], [home, 0o755, Number(uid), Number(gid)],
    ['/var/lib/dpkg', 0o755, 0, 0], ['/usr/share/fibermap', 0o755, 0, 0],
  ]) {
    const destination = resolve(output, `.${directory}`);
    await mkdir(destination, { recursive: true, mode });
    await chmod(destination, mode);
    await chown(destination, uidValue, gidValue);
  }

  const status = `${[...statuses.values()].map((entry) => entry.status).join('\n\n')}\n`;
  const statusPath = join(output, 'var/lib/dpkg/status');
  await writeFile(statusPath, status, { mode: 0o644 });
  const packageRecords = [...statuses.entries()].map(([nameValue, entry]) => ({
    name: nameValue,
    version: entry.fields.get('Version'),
    source: entry.fields.get('Source') ?? nameValue,
    architecture: entry.fields.get('Architecture'),
    status: entry.fields.get('Status'),
    depends: dependenciesOf(entry.fields),
  }));
  const osRelease = Object.fromEntries((await readFile(join(source, 'usr/lib/os-release'), 'utf8'))
    .split(/\r?\n/).filter((line) => /^[A-Z_]+=.*/.test(line))
    .map((line) => {
      const at = line.indexOf('=');
      return [line.slice(0, at), line.slice(at + 1).replace(/^"|"$/g, '')];
    }));
  const bundledVersionNames = [
    'acorn', 'ada', 'amaro', 'brotli', 'c-ares', 'icu', 'llhttp', 'nghttp2', 'nghttp3', 'ngtcp2',
    'openssl', 'simdjson', 'simdutf', 'sqlite', 'tz', 'undici', 'uv', 'uvwasi', 'v8', 'zlib', 'zstd',
  ];
  const inventory = {
    schema: 'fibermap-runtime-rootfs-inventory/v1',
    os: { family: osRelease.ID, version: osRelease.VERSION_ID, codeName: osRelease.VERSION_CODENAME, architecture: process.arch },
    baseOsReleaseSha256: sha256(await readFile(join(source, 'usr/lib/os-release'))),
    runtimeUser: { name, uid: Number(uid), gid: Number(gid), home, shell: '/bin/sh' },
    packages: packageRecords,
    omittedOptionalFiles: omittedOptionalFiles.sort((a, b) => a.path.localeCompare(b.path)),
    files: records.sort((a, b) => a.path.localeCompare(b.path) || (a.package ?? '').localeCompare(b.package ?? '')),
    imageAssets: {
      nodeRuntime: {
        version: process.versions.node,
        binaryPath: '/usr/local/bin/node',
        binarySha256: sha256(await readFile(join(source, 'usr/local/bin/node'))),
        bundledComponents: Object.fromEntries(bundledVersionNames.filter((key) => process.versions[key])
          .map((key) => [key, process.versions[key]])),
        builtinQuicModules: builtinModules.filter((name) => name.includes('quic')),
        builtInRootCertificateCount: rootCertificates.length,
      },
      nodeEntrypoint: '/usr/local/bin/docker-entrypoint.sh',
      osReleaseMetadata: 'Debian release identity copied from the pinned upstream Node base image',
    },
  };
  const inventoryBytes = Buffer.from(`${JSON.stringify(inventory, null, 2)}\n`);
  await writeFile(join(output, 'usr/share/fibermap/runtime-os-inventory.json'), inventoryBytes, { mode: 0o644 });
  return {
    packageCount: packageRecords.length,
    packageNames: packageRecords.map((p) => p.name),
    fileCount: records.length,
    omittedOptionalFileCount: omittedOptionalFiles.length,
    statusSha256: sha256(Buffer.from(status)),
    inventorySha256: sha256(inventoryBytes),
    outputRoot: output,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const options = parseOptions(process.argv.slice(2));
    const sourceRoot = options.get('source-root');
    const queryBinary = options.get('dpkg-query') ?? 'dpkg-query';
    const result = await assembleRuntimeRoot({
      sourceRoot,
      outputRoot: options.get('output-root'),
      query: {
        status: async (name) => execFileSync(queryBinary, ['-s', name], { encoding: 'utf8' }),
        files: async (name) => execFileSync(queryBinary, ['-L', name], { encoding: 'utf8' }).split(/\r?\n/).filter(Boolean),
      },
    });
    process.stdout.write(`${JSON.stringify({ result: 'PASS', ...result }, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`runtime rootfs assembly failed: ${error.stack ?? error.message}\n`);
    process.exitCode = 1;
  }
}
