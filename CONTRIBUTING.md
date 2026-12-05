# Contributing to FiberMap

Thank you for contributing. This project uses a review-first workflow and a
strict separation between development code and production trust.

## Before you start

- Read `SECURITY.md`. Do not open public issues for vulnerabilities.
- Read `docs/architecture/` for the current domain ownership and design contracts.
- Search existing issues and pull requests before starting significant work.

## Development setup

FiberMap requires Node.js `>=24.22.2 <25`, pnpm `12.16.1`, Docker with Compose v2,
and Python `3.12+` for the witness component.

```bash
bash scripts/dev-secrets.sh
pnpm install --frozen-lockfile
pnpm check
bash witness/tests/run-all.sh
```

Integration and browser tests require the Compose services and are run with
`pnpm test:integration` and `pnpm test:e2e`.

## Making changes

1. Create a topic branch from the default branch.
2. Keep changes focused and preserve domain ownership boundaries.
3. Add or update tests for behavior changes.
4. Do not commit generated output, caches, local `.env` files, credentials,
   certificates, private keys, database dumps or runtime state.
5. Do not weaken tenant isolation, audit integrity, authorization checks or
   fail-closed validation to make a test pass.

## Code style

- TypeScript/JavaScript formatting and linting use Biome: `pnpm lint` and
  `pnpm format:check`.
- Python follows the existing style of the `witness/` package and must pass its
  test suite.
- SQL migrations are immutable once released. Add a new numbered migration
  instead of editing an applied migration.
- Prefer explicit, typed contracts over implicit cross-domain access.

## Commits and sign-off

Commits should be clear and scoped. Contributions must be signed off under the
Developer Certificate of Origin 1.1:

```text
Signed-off-by: Your Name <your-email@example.com>
```

Use `git commit -s` to add the sign-off. By signing off, you certify that you
have the right to submit the contribution under the project license.

If your employer or another party owns intellectual property in your
contribution, confirm that you are authorized to contribute it before opening a
pull request. Maintainers may request an additional contributor agreement for
substantial or corporate contributions.

## Pull requests

- Describe the problem, the change and the evidence (tests, logs, scans).
- Link related issues and architecture decisions.
- Keep pull requests reviewable. Large changes may be split.
- CI must pass. Security-sensitive changes require explicit maintainer review.
- Do not merge your own security-sensitive pull request without review.

## Licensing

FiberMap is licensed under the Apache License, Version 2.0. By contributing you
agree that your contribution is licensed under the same terms. Do not add
third-party code, assets or data unless:

- the license is compatible with Apache 2.0 distribution;
- required notices and attribution are included; and
- the change is called out in the pull request.

Do not relicense third-party components.

## Security-sensitive work

Do not include real credentials, production certificates, customer data,
private hostnames, internal IP addresses or operational runbooks in commits,
issues, tests or fixtures. Use synthetic fixtures and `example.test` domains.
