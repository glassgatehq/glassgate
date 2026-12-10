# Governance

Glassgate is an open-source project (`AGPL-3.0-only`) currently maintained in alpha (`v0.1.x`) by the project founder and maintainers.

## Maintainer Responsibilities

- Preserve Glassgate's core design principles ([`PRINCIPLES.md`](./PRINCIPLES.md)) and non-negotiable security invariants ([`THREAT_MODEL.md`](./THREAT_MODEL.md)).
- Keep baseline privacy, portable memory, scoped permissions, approvals, tool firewall, and instant revocation in the open-source core.
- Review pull requests, coordinate private vulnerability disclosures ([`SECURITY.md`](./SECURITY.md)), and cut versioned releases with migration notes.

## Decision Making

- **Day-to-day changes:** Handled via pull requests with automated CI checks and maintainer review.
- **Architectural changes:** Consequential changes to trust boundaries, storage schemas, protocols, or runtime topology are documented in [`ARCHITECTURE.md`](./ARCHITECTURE.md) and discussed in GitHub Discussions or PR design summaries.
- **Major protocol or governance changes:** Proposed and discussed publicly in GitHub Discussions before implementation.
- **Security fixes:** Handled through coordinated private disclosure under [`SECURITY.md`](./SECURITY.md).

## Versioning, Releases & Product Planning

- **Branching & Releases:** Glassgate uses trunk-based development on `main` with [Semantic Versioning](https://semver.org/) and separate distribution channels (`edge`, `nightly`, `next` pre-releases, and `latest` stable releases). See [`docs/development/releasing.md`](./docs/development/releasing.md).
- **Milestones & Roadmap:** Upcoming release bundles are tracked as GitHub Milestones and on the public GitHub Project board, complemented by high-level themes in [`ROADMAP.md`](./ROADMAP.md).
- **Pre-1.0 compatibility:** While in `0.x`, minor releases may introduce schema or configuration changes documented in [`CHANGELOG.md`](./CHANGELOG.md) with explicit upgrade and migration steps.
