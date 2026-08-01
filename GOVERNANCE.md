# Governance

Rosetta Protocol 3.0 is an open research standards candidate. Governance is designed to evolve
from maintainer-led stewardship toward multi-implementer, multi-stakeholder control.

## Roles

### Maintainer

The initial maintainer is Hooman David Behzadi (`@rosettaprotocol`). The maintainer manages
releases, security coordination, repository administration, and acceptance of changes.

### Contributors

Contributors submit code, documentation, research evidence, schemas, profiles, and conformance
vectors through issues and pull requests.

### Implementers and reviewers

Independent implementers and domain reviewers may participate without contributing code. Their
interoperability findings and security objections receive the same technical consideration as
implementation pull requests.

## Decision process

- Non-normative fixes may be accepted through ordinary pull-request review.
- Normative Core changes require an RSP, public review, updated schemas and vectors, and a stated
  compatibility decision.
- Security fixes may be developed privately and disclosed after a patched release is available.
- Releases use semantic versioning. Breaking normative changes require a major Core version.

## Conflict of interest and neutrality

Rosetta Core must remain implementable without purchasing a hosted service or adopting Rosetta
Guard, Reflex, or Detect. No detector, model provider, cloud, identity system, or policy language
receives mandatory privileged status in the universal Core.

## Governance transition

The project will seek additional maintainers after independent implementations or sustained
external contributions exist. A future technical steering committee should include independent
implementers, security researchers, agent-protocol stakeholders, and deployment representatives.
