import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/integration/**/*.spec.ts'],
    globalSetup: ['./test/integration/global-setup.ts'],
    testTimeout: 180000,
    hookTimeout: 120000,
    pool: 'forks',
    maxWorkers: 1,
    minWorkers: 1,
  },
});
