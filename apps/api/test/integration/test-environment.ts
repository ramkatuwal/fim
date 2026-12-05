import { URL } from 'node:url';

export function assertIsolatedIntegrationEnvironment(): void {
  const phase = process.env.TEST_PHASE;
  if (phase !== 'p00' && phase !== 'p01' && phase !== 'p02') {
    throw new Error('Integration tests require TEST_PHASE=p00, TEST_PHASE=p01, or TEST_PHASE=p02');
  }
  if (process.env.TEST_ISOLATED_DB !== 'true') {
    throw new Error('Integration tests require TEST_ISOLATED_DB=true');
  }
  const project = process.env.TEST_COMPOSE_PROJECT ?? '';
  if (
    !/^fibermap-p0[012]-it-[a-f0-9]{12}$/.test(project) ||
    !project.startsWith(`fibermap-${phase}-it-`)
  ) {
    throw new Error('Integration tests require a generated isolated Compose project identity');
  }
  const expectedDatabase =
    phase === 'p02' ? 'fibermap_p02_it' : phase === 'p01' ? 'fibermap_p01_it' : 'fibermap_it';
  if (process.env.TEST_EXPECTED_DB !== expectedDatabase) {
    throw new Error(`Integration tests require TEST_EXPECTED_DB=${expectedDatabase}`);
  }

  const migrationUrl = requiredUrl('FIM_MIGRATION_DATABASE_URL');
  const apiUrl = requiredUrl('FIM_DATABASE_URL');
  const workerUrl = requiredUrl('FIM_WORKER_DATABASE_URL');
  if (
    migrationUrl.hostname !== 'db' ||
    apiUrl.hostname !== 'db' ||
    workerUrl.hostname !== 'db' ||
    migrationUrl.pathname !== `/${expectedDatabase}` ||
    apiUrl.pathname !== `/${expectedDatabase}` ||
    workerUrl.pathname !== `/${expectedDatabase}`
  ) {
    throw new Error(
      'Integration database connections must target the isolated db service/database',
    );
  }
  if (decodeURIComponent(migrationUrl.username) !== 'fm_migrator') {
    throw new Error('Integration migration connection must use fm_migrator');
  }
  if (decodeURIComponent(apiUrl.username) !== 'fm_api_login') {
    throw new Error('Integration API connection must use fm_api_login');
  }
  if (decodeURIComponent(workerUrl.username) !== 'fm_worker_login') {
    throw new Error('Integration worker connection must use fm_worker_login');
  }

  const testApiUrl = new URL(required('TEST_API_URL'));
  if (testApiUrl.hostname !== 'api' || testApiUrl.port !== '3000') {
    throw new Error('Integration API requests must target the isolated Compose api service');
  }
  if (
    process.env.TEST_ALLOW_PLATFORM_BOOTSTRAP === 'true' &&
    process.env.FIM_PLATFORM_AUDIT_SCOPE_ID === undefined
  ) {
    throw new Error('Platform bootstrap tests require an isolated platform audit scope');
  }
}

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required for isolated integration tests`);
  return value;
}

function requiredUrl(name: string): URL {
  return new URL(required(name));
}
