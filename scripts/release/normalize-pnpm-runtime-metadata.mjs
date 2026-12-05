#!/usr/bin/env node
import { rm, stat } from 'node:fs/promises';
import { resolve } from 'node:path';

const args = process.argv.slice(2);
const rootIndex = args.indexOf('--root');
if (rootIndex === -1 || !args[rootIndex + 1]) {
  process.stderr.write('Usage: normalize-pnpm-runtime-metadata.mjs --root <workspace-root>\n');
  process.exit(2);
}

const root = resolve(args[rootIndex + 1]);
const metadataPaths = [
  'node_modules/.modules.yaml',
  'node_modules/.pnpm-workspace-state-v1.json',
  'node_modules/.pnpm/lock.yaml',
];

for (const relativePath of metadataPaths) {
  const path = resolve(root, relativePath);
  const metadata = await stat(path).catch(() => undefined);
  if (!metadata?.isFile()) {
    throw new Error(`Expected build-only pnpm metadata is missing: ${relativePath}`);
  }
  await rm(path);
}

process.stdout.write(`Removed ${metadataPaths.length} build-only pnpm metadata files.\n`);
