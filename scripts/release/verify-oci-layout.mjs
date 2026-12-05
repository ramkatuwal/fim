import { createHash } from 'node:crypto';
import { readFile, lstat } from 'node:fs/promises';
import { isAbsolute, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const DIGEST = /^sha256:([a-f0-9]{64})$/;

function inside(root, candidate) {
  const rel = relative(root, candidate);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

async function readRegular(root, relativePath) {
  if (typeof relativePath !== 'string' || relativePath.length === 0 || relativePath.includes('\0')) {
    throw new Error('invalid OCI relative path');
  }
  const path = resolve(root, relativePath);
  if (!inside(resolve(root), path)) throw new Error('OCI path escapes layout root');
  const st = await lstat(path);
  if (!st.isFile() || st.isSymbolicLink()) throw new Error(`OCI payload is not a regular file: ${relativePath}`);
  return readFile(path);
}

async function verifyDescriptor(root, descriptor) {
  const match = DIGEST.exec(descriptor?.digest ?? '');
  if (!match) throw new Error('unsupported OCI descriptor digest');
  const hex = match[1];
  const bytes = await readRegular(root, `blobs/sha256/${hex}`);
  if (sha256(bytes) !== hex) throw new Error(`OCI blob digest mismatch: sha256:${hex}`);
  if (descriptor.size !== bytes.length) throw new Error(`OCI blob size mismatch: sha256:${hex}`);
  return bytes;
}

export async function inspectOciLayout(layoutPath, expectedManifestDigest, expectedConfigDigest, expectedPlatform) {
  const root = resolve(layoutPath);
  const layout = JSON.parse(await readRegular(root, 'oci-layout'));
  if (layout.imageLayoutVersion !== '1.0.0') throw new Error('unsupported OCI image layout version');
  const index = JSON.parse(await readRegular(root, 'index.json'));
  if (!Array.isArray(index.manifests)) throw new Error('OCI index has no manifests array');
  const platformParts = expectedPlatform.split('/');
  if (platformParts.length !== 2) throw new Error('expected platform must be os/architecture');
  const [expectedOs, expectedArch] = platformParts;
  const candidates = index.manifests.filter((d) =>
    d.platform?.os === expectedOs && d.platform?.architecture === expectedArch && d.digest === expectedManifestDigest);
  if (candidates.length !== 1) throw new Error('OCI index does not contain exactly one expected platform manifest');
  const descriptor = candidates[0];
  const manifestBytes = await verifyDescriptor(root, descriptor);
  const manifest = JSON.parse(manifestBytes);
  const manifestHex = DIGEST.exec(expectedManifestDigest)?.[1];
  if (!manifestHex || sha256(manifestBytes) !== manifestHex) throw new Error('OCI manifest identity mismatch');
  const configBytes = await verifyDescriptor(root, manifest.config);
  if (manifest.config.digest !== expectedConfigDigest) throw new Error('OCI config digest does not match release manifest');
  const configHex = DIGEST.exec(expectedConfigDigest)?.[1];
  if (!configHex || sha256(configBytes) !== configHex) throw new Error('OCI config content digest mismatch');
  const config = JSON.parse(configBytes);
  if (config.os !== expectedOs || config.architecture !== expectedArch) throw new Error('OCI config platform mismatch');
  if (!Array.isArray(manifest.layers)) throw new Error('OCI manifest layers must be an array');
  for (const layer of manifest.layers) await verifyDescriptor(root, layer);
  return { manifestDigest: expectedManifestDigest, configDigest: expectedConfigDigest,
    platform: expectedPlatform, layerCount: manifest.layers.length, mediaType: manifest.mediaType };
}

export { inside };

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const options = new Map();
    const argv = process.argv.slice(2);
    for (let i = 0; i < argv.length; i += 2) {
      if (!argv[i]?.startsWith('--') || !argv[i + 1]) throw new Error('arguments must be --name value pairs');
      options.set(argv[i].slice(2), argv[i + 1]);
    }
    for (const required of ['layout','manifest-digest','config-digest','platform']) {
      if (!options.has(required)) throw new Error(`missing --${required}`);
    }
    const result = await inspectOciLayout(options.get('layout'), options.get('manifest-digest'), options.get('config-digest'), options.get('platform'));
    process.stdout.write(`${JSON.stringify({ result: 'PASS', ...result }, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`OCI layout verification failed: ${error.message}\n`);
    process.exitCode = 1;
  }
}
