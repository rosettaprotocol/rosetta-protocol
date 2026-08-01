# Security Policy

## Supported release

Rosetta Protocol 3.0 is the current research standards-candidate release.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Use GitHub private vulnerability
reporting for this repository. Include:

- affected version and component;
- reproduction steps or a minimal proof of concept;
- expected security impact;
- whether the issue has been disclosed elsewhere;
- any suggested mitigation.

Do not include live credentials, private customer data, production signing keys, or exploit data
that is unnecessary to reproduce the issue.

## Coordinated disclosure

The maintainer will acknowledge a credible report, assess severity, develop and test a fix, and
coordinate a disclosure date. Timelines depend on complexity and deployment risk. Credit will be
offered unless the reporter requests anonymity.

## Security posture

The reference implementation uses deny-by-default authorization, exact request binding, bounded
input processing, explicit effect receipts, Ed25519 signatures, revocation and fencing, privacy
sanitization, and signed experiment provenance. It remains research software and requires
independent review before production use.

## Key handling

Never use test-vector keys in deployment. Production systems should use managed or HSM-backed
keys, rotation, revocation, audit, least privilege, and protected time/fencing sources.
