import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { mergeRuntimeImageSbom } from '../merge-runtime-image-sbom.mjs';

const inventory = {
  schema: 'fibermap-runtime-rootfs-inventory/v1',
  os: { family: 'debian', version: '13.8', codeName: 'trixie', architecture: 'x64' },
  packages: [
    { name: 'dash', version: '0.5.12-12', source: 'dash', architecture: 'amd64', status: 'install ok installed', depends: ['debianutils', 'libc6'] },
    { name: 'debianutils', version: '5.23.2', source: 'debianutils', architecture: 'amd64', status: 'install ok installed', depends: ['libc6'] },
    { name: 'gcc-14-base', version: '14.2.0-19', source: 'gcc-14', architecture: 'amd64', status: 'install ok installed', depends: [] },
    { name: 'libc6', version: '2.41-12+deb13u5', source: 'glibc', architecture: 'amd64', status: 'install ok installed', depends: ['libgcc-s1'] },
    { name: 'libgcc-s1', version: '14.2.0-19', source: 'gcc-14', architecture: 'amd64', status: 'install ok installed', depends: ['gcc-14-base', 'libc6'] },
    { name: 'libstdc++6', version: '14.2.0-19', source: 'gcc-14', architecture: 'amd64', status: 'install ok installed', depends: ['gcc-14-base', 'libc6', 'libgcc-s1'] },
  ],
  files: [],
  imageAssets: {
    nodeRuntime: {
      version: '24.22.3', binaryPath: '/usr/local/bin/node', binarySha256: 'a'.repeat(64),
      bundledComponents: { openssl: '3.5.9', sqlite: '3.54.1', icu: '78.3' },
      builtinQuicModules: [], builtInRootCertificateCount: 118,
    },
  },
};

const sbom = {
  bomFormat: 'CycloneDX', specVersion: '1.5', serialNumber: 'urn:uuid:old', version: 1,
  metadata: { component: { type: 'application', name: 'FiberMap', version: '0.1.0' }, properties: [] },
  components: [
    { type: 'application', name: '@fibermap/api', version: '0.1.0', 'bom-ref': 'pkg:npm/%40fibermap/api@0.1.0' },
    { type: 'application', name: '@fibermap/worker', version: '0.1.0', 'bom-ref': 'pkg:npm/%40fibermap/worker@0.1.0' },
    { type: 'library', name: 'pg', version: '8.23.1', 'bom-ref': 'pkg:npm/pg@8.23.1' },
  ],
  dependencies: [{ ref: 'pkg:npm/%40fibermap/api@0.1.0', dependsOn: ['pkg:npm/pg@8.23.1'] }],
};

describe('complete runtime image SBOM merge', () => {
  it('adds the exact OS package closure and Node-bundled components to the dependency graph', () => {
    const merged = mergeRuntimeImageSbom(sbom, inventory, 'b'.repeat(64));
    const byName = new Map(merged.components.map((component) => [component.name, component]));
    const api = merged.dependencies.find((edge) => edge.ref === 'pkg:npm/%40fibermap/api@0.1.0');
    const nodeRuntime = byName.get('Node.js runtime');
    const nodeEdge = merged.dependencies.find((edge) => edge.ref === nodeRuntime['bom-ref']);

    assert.equal(merged.components.filter((component) => component.type === 'operating-system').length, 6);
    assert.equal(byName.get('openssl').version, '3.5.9');
    assert.equal(byName.get('sqlite').version, '3.54.1');
    assert.equal(byName.get('libc6').version, '2.41-12+deb13u5');
    assert.ok(api.dependsOn.includes(nodeRuntime['bom-ref']));
    assert.ok(nodeEdge.dependsOn.includes('pkg:deb/debian/libc6@2.41-12%2Bdeb13u5?arch=amd64&distro=debian-13.8'));
    assert.equal(merged.metadata.properties.find((property) => property.name === 'fibermap:runtime-os-inventory-sha256').value, 'b'.repeat(64));
    assert.notEqual(merged.serialNumber, sbom.serialNumber);
    assert.equal(sbom.components.length, 3);
  });

  it('fails closed when an OS package dependency is absent from the inventory', () => {
    const incomplete = structuredClone(inventory);
    incomplete.packages = incomplete.packages.filter((pkg) => pkg.name !== 'libc6');
    assert.throws(() => mergeRuntimeImageSbom(sbom, incomplete, 'b'.repeat(64)), /missing Node ABI dependency libc6/);
  });
});
