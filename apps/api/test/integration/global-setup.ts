import { assertIsolatedIntegrationEnvironment } from './test-environment.js';

export default function setup(): void {
  assertIsolatedIntegrationEnvironment();
}
