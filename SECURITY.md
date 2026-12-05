# Security Policy

## Supported versions

FiberMap is currently a **software source release**. There is no production-
qualified or commercially supported version. Security fixes are applied to the
default branch; older snapshots are not maintained.

This project does not provide production trust activation, signing-key custody,
hardware qualification or managed deployment. Do not represent a deployment of
this source as production-qualified without your own independent assessment.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a suspected
vulnerability.**

Report privately using GitHub Security Advisories for this repository:

1. Open the repository's **Security** tab.
2. Select **Report a vulnerability**.
3. Include affected version/commit, reproduction steps, impact and any suggested
   remediation.

If private advisories are unavailable, contact the repository maintainers
through the repository owner's GitHub profile and request a private channel.

Please include:

- the exact commit or release identifier;
- the affected component (`apps/api`, `apps/web`, `apps/worker`, `witness`,
  database, deployment tooling);
- whether the issue crosses a tenant, identity, audit or key-trust boundary;
- a minimal reproduction using synthetic data.

## What to expect

- Acknowledgement of receipt as soon as practical.
- An initial triage assessment and severity classification.
- Coordinated disclosure after a fix is available, unless earlier disclosure is
  required by law or active exploitation.

Do not access, modify or exfiltrate data that is not yours. Do not test against
production systems or infrastructure you do not own or have written permission
to test. Use local, disposable environments.

## Scope

In scope:

- authentication, session and authorization logic;
- tenant isolation and cross-domain access controls;
- audit-chain, outbox and idempotency integrity;
- witness receipt-chain, canonicalization, CMS, CRL and TLS validation;
- injection, deserialization and input-validation flaws;
- secret exposure or unsafe default configuration in this source tree.

Out of scope:

- vulnerabilities in third-party dependencies that are already publicly known
  and have no project-specific impact (report them upstream as well);
- findings that require a compromised host, root access or physical access,
  except where the project claims to defend that boundary;
- missing production hardening that is explicitly documented as out of scope;
- social engineering and denial-of-service without a project-specific weakness.

## Safe harbor

We will not pursue legal action for good-faith security research that respects
this policy, avoids privacy violations, avoids service disruption, and gives us
reasonable time to respond before public disclosure.
