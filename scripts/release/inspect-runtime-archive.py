#!/usr/bin/env python3
"""Inspect docker-save layers and a non-running container rootfs for runtime policy."""
import hashlib
import io
import json
import pathlib
import re
import sys
import tarfile

if len(sys.argv) != 4:
    raise SystemExit('usage: inspect-runtime-archive.py <image-save.tar> <rootfs.tar> <image-ref>')
save_path, rootfs_path, image_ref = sys.argv[1:]

forbidden = [
    re.compile(r'^app/(?:apps/(?:api|web|worker)/)?test(?:/|$)'),
    re.compile(r'^app/apps/(?:api|web|worker)/src(?:/|$)'),
    re.compile(r'^app/docs(?:/|$)'),
    re.compile(r'^app/recovery-review(?:/|$)'),
    # Match first-party and nested third-party workflow/metadata directories.
    re.compile(r'(?:^|/)\.github(?:/|$)'),
    re.compile(r'^app/scripts/(?:p00-|p01-|p02-|dev-secrets)'),
    re.compile(r'^usr/local/lib/node_modules/(?:npm|corepack)(?:/|$)'),
    re.compile(r'^opt/yarn-v1\.22\.22(?:/|$)'),
    re.compile(r'^usr/local/bin/(?:npm|npx|corepack|yarn|yarnpkg)$'),
    re.compile(r'^app/node_modules/\.pnpm/(?:vitest|typescript|tsx|vite|@biomejs\+biome|@playwright\+test|@axe-core\+playwright|supertest|@nestjs\+testing)@'),
    re.compile(r'^(?:usr/bin|bin)/(?:apt|apt-cache|apt-get|apt-mark|dpkg|dpkg-query|bash|mount|nsenter|infocmp|perl|openssl|sed|tar)$'),
    re.compile(r'^var/lib/dpkg/(?:info|updates|triggers)(?:/|$)'),
    re.compile(r'^usr/lib/(?:x86_64-linux-gnu/)?lib(?:acl|sqlite3|ssl|systemd|udev|tinfo|mount|blkid|smartcols|uuid|lastlog2)[^/]*\.so'),
]
required = [
    'app/apps/api/dist/main.js', 'app/apps/api/dist/fiberctl.js',
    'app/apps/web/dist/index.html', 'app/apps/worker/dist/main.js',
    'app/packages/contracts/dist/index.js', 'app/scripts/migrate.sh',
    'app/db/migrations/041-phase-02-recovery-generation-escalation.sql',
    'app/db/migrations/042-phase-02-d02-fenced-tenant-status-maintenance.sql',
    'bin', 'usr/bin/dash', 'usr/bin/sh', 'usr/lib64/ld-linux-x86-64.so.2',
    'usr/local/bin/node', 'var/lib/dpkg/status', 'usr/share/fibermap/runtime-os-inventory.json',
]
required_prefixes = [
    'app/node_modules/.pnpm/node-pg-migrate@9.0.0',
    'app/node_modules/.pnpm/pg@8.23.1',
]

def normalized(name):
    while name.startswith('./'):
        name = name[2:]
    return name.rstrip('/')

with tarfile.open(save_path, 'r:*') as archive:
    manifest_member = archive.extractfile('manifest.json')
    if manifest_member is None:
        raise SystemExit('docker save archive lacks manifest.json')
    docker_manifest = json.load(manifest_member)
    if len(docker_manifest) != 1:
        raise SystemExit(f'expected one image in docker save archive, found {len(docker_manifest)}')
    image = docker_manifest[0]
    config_bytes = archive.extractfile(image['Config']).read()
    config = json.loads(config_bytes)
    layer_records = []
    layer_violations = []
    for layer_name in image['Layers']:
        raw = archive.extractfile(layer_name).read()
        layer_hash = hashlib.sha256(raw).hexdigest()
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:*') as layer:
            names = [normalized(item.name) for item in layer.getmembers()]
        bad = [name for name in names if any(rule.search(name) for rule in forbidden)]
        layer_violations.extend({'layer': layer_name, 'path': name} for name in bad)
        layer_records.append({'path': layer_name, 'sha256': layer_hash, 'entries': len(names)})

with tarfile.open(rootfs_path, 'r:*') as rootfs:
    root_members = {normalized(item.name): item for item in rootfs.getmembers() if normalized(item.name)}
    root_names = list(root_members)
    root_set = set(root_names)
    root_violations = [name for name in root_names if any(rule.search(name) for rule in forbidden)]
    missing = [name for name in required if name not in root_set]
    missing.extend(name for name in required_prefixes if not any(p.startswith(name) for p in root_set))
    os_inventory_errors = []
    os_packages = []
    runtime_os_inventory = None
    inventory_member = rootfs.extractfile('usr/share/fibermap/runtime-os-inventory.json')
    if inventory_member is None:
        os_inventory_errors.append('missing runtime OS inventory')
    else:
        runtime_os_inventory = json.load(inventory_member)
        os_packages = sorted(p.get('name', '') for p in runtime_os_inventory.get('packages', []))
        expected_os_packages = ['dash', 'debianutils', 'gcc-14-base', 'libc6', 'libgcc-s1', 'libstdc++6']
        if os_packages != expected_os_packages:
            os_inventory_errors.append(f'OS package allowlist mismatch: {os_packages!r}')
        status_member = rootfs.extractfile('var/lib/dpkg/status')
        if status_member is None:
            os_inventory_errors.append('missing dpkg inventory status')
        else:
            status_packages = sorted(re.findall(r'^Package:\s*(\S+)', status_member.read().decode(), re.MULTILINE))
            if status_packages != expected_os_packages:
                os_inventory_errors.append(f'dpkg status package mismatch: {status_packages!r}')
        for entry in runtime_os_inventory.get('files', []):
            path = normalized(entry.get('path', '').lstrip('/'))
            member = root_members.get(path)
            if member is None:
                os_inventory_errors.append(f'inventory path absent from rootfs: {path}')
                continue
            if entry.get('type') == 'symlink':
                if not member.issym() or member.linkname != entry.get('target'):
                    os_inventory_errors.append(f'inventory symlink mismatch: {path}')
            elif entry.get('sha256'):
                payload = rootfs.extractfile(member)
                if payload is None or hashlib.sha256(payload.read()).hexdigest() != entry['sha256']:
                    os_inventory_errors.append(f'inventory file hash mismatch: {path}')
    native_addons = sorted(path for path in root_names if path.startswith('app/') and path.endswith('.node'))
    if native_addons:
        os_inventory_errors.append(f'native Node addons present: {native_addons[:20]!r}')
    package_manifest_violations = []
    for package_path in ['app/package.json', 'app/apps/api/package.json', 'app/apps/worker/package.json', 'app/packages/contracts/package.json']:
        member = rootfs.extractfile(package_path)
        if member is None:
            package_manifest_violations.append({'path': package_path, 'error': 'missing'})
            continue
        pkg = json.load(member)
        if pkg.get('devDependencies'):
            package_manifest_violations.append({'path': package_path, 'error': 'devDependencies present'})
        scripts = pkg.get('scripts', {})
        if package_path == 'app/package.json' and set(scripts) - {'migrate', 'fiberctl'}:
            package_manifest_violations.append({'path': package_path, 'error': 'non-runtime root scripts present'})
runtime_user = config.get('config', {}).get('User', '')
if runtime_user != 'node':
    package_manifest_violations.append({'path': 'image config', 'error': f'expected non-root user node, got {runtime_user!r}'})

result = {
    'imageReference': image_ref,
    'dockerImageConfigDigest': 'sha256:' + hashlib.sha256(config_bytes).hexdigest(),
    'architecture': config.get('architecture'),
    'os': config.get('os'),
    'runtimeUser': runtime_user,
    'layerCount': len(layer_records),
    'layers': layer_records,
    'finalRootfsFileCount': len(root_set),
    'requiredRuntimePaths': required,
    'missingRequiredPaths': missing,
    'forbiddenFinalPaths': root_violations,
    'forbiddenLayerPaths': layer_violations,
    'runtimePackageManifestViolations': package_manifest_violations,
    'runtimeOsPackages': os_packages,
    'runtimeOsInventoryErrors': os_inventory_errors,
    'nativeNodeAddonCount': len(native_addons),
    'result': 'PASS' if not (missing or root_violations or layer_violations or package_manifest_violations) else 'FAIL',
}
if os_inventory_errors:
    result['result'] = 'FAIL'
print(json.dumps(result, sort_keys=True, indent=2))
sys.exit(0 if result['result'] == 'PASS' else 1)
