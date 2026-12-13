# Licensing & Commercial Strategy

> **Note:** This document explains how Glassgate is licensed and how future commercial offerings relate to the open-source core. It is not legal advice. In any conflict between this summary and the license text, [`LICENSE`](./LICENSE) governs.

## 1. Core License: GNU AGPL-3.0-only

All Glassgate-owned core source code in this repository is currently licensed under the **GNU Affero General Public License v3.0 only** (`SPDX-License-Identifier: AGPL-3.0-only`).

### What this permits

- **Personal and commercial use:** You may use, run, and self-host Glassgate personally or commercially inside your company without paying license fees.
- **Self-hosting:** You may deploy unmodified or modified copies of Glassgate for yourself, your team, or your organization.
- **Modification and redistribution:** You may modify and redistribute Glassgate under the terms of `AGPL-3.0-only`.
- **Network-accessible deployments & third-party hosting:** AGPL-3.0 does **not** prohibit commercial or competing hosting. However, under **AGPL-3.0 Section 13**, anyone who modifies Glassgate and makes that modified version accessible to users over a computer network **must prominently offer all users the Corresponding Source of their modified version at no charge under `AGPL-3.0-only`**. In practice, this ensures commercial hosters who build proprietary enhancements on top of Glassgate must contribute those modifications back under AGPL-3.0-only—or obtain a separate commercial license from the copyright holder.

### Operator obligations when deploying

1. **Preserve notices:** Retain copyright, license, warranty disclaimer, and third-party attribution notices (`LICENSE` and `NOTICE`).
2. **Interactive legal notices (Section 5(d)):** Keep the **About & Open-Source Notices** panel accessible in the Web Cockpit (`Settings` -> `About & Open-Source Notices`).
3. **Corresponding Source offer (Section 13):**
   - For unmodified official releases, Corresponding Source is available from the official public repository and release tags (`https://github.com/glassgatehq/glassgate`).
   - For modified network-accessible deployments, set `GLASSGATE_SOURCE_URL` (and optionally `NEXT_PUBLIC_SOURCE_URL` at web build time) to a public URL where users can download the exact Corresponding Source for the running build (for example, your public fork commit/tag or source tarball). The Web Cockpit surfaces this link in **Settings -> About & Open-Source Notices**.

---

## 2. Commercial Protection & Open-Core Architecture

Glassgate's founding commitment is that baseline AI safety, privacy, portable memory, scoped permissions, approvals, local firewall checks, and instant revocation stay **open and genuinely usable without a paid subscription**.

To fund sustainable development while preventing closed-source commercial appropriation, Glassgate supports a two-layer commercial strategy:

### Layer 1: `AGPL-3.0-only` Core + Commercial Dual Licensing (Available to the Copyright Holder)

- **Community / Open-Source track (`AGPL-3.0-only`):** Free to use, self-host, and modify. Any modified network-accessible service must publish its Corresponding Source under `AGPL-3.0-only` (Section 13).
- **Commercial Dual License (optional future offering):** Organizations or commercial vendors that wish to embed or run modified versions of Glassgate privately without AGPL Section 13 source-disclosure obligations may purchase a separate commercial license from the copyright holder.
- **Contribution requirement for dual licensing:** Because AGPL alone does not grant relicensing rights over third-party code, a counsel-reviewed **Contributor License Agreement (CLA)** is required before accepting external contributions if commercial dual licensing is enabled (a DCO alone verifies provenance, not relicensing rights). Until a CLA is adopted, contributions are received under `AGPL-3.0-only` ("inbound = outbound").

### Layer 2: Optional Directory-Split Enterprise Modules (`ee/` — Future Pattern)

If Glassgate later introduces enterprise or managed-cloud-only features that explicitly restrict competing commercial SaaS offerings (following the directory-split pattern used by projects such as OpenWork, PostHog, GitLab, and Infisical), those modules will live in a clearly separated `ee/` directory with its own `ee/LICENSE` rather than changing the license of existing core code:

| Directory | License | Purpose | Competing SaaS Hosting |
| --- | --- | --- | --- |
| `apps/`, `packages/` (Core — **shipped today**) | **`AGPL-3.0-only`** (OSI Open Source) | Complete self-hostable control plane: MCP gateway, OAuth 2.1, Spaces/RLS, Profiles, Executor (`SecretHandle`), Approvals, Lockdown, Memory, Skills, and local Semantic Firewall | Permitted; **modified network services must open-source their Corresponding Source under AGPL-3.0-only** |
| `ee/` (**future, not yet present**) | Source-available commercial license (e.g., **FSL-1.1** with 2-year open-source conversion, or **Glassgate EE Commercial License**) | Enterprise & managed-cloud capabilities: org SSO/SAML/SCIM, compliance/SIEM exports, multi-tenant cloud billing/control plane, managed OAuth connector hub, enterprise firewall threat feeds, HSM/KMS integration | **Explicitly restricted** (prohibited for competing commercial services without a subscription/license; source remains auditable) |
| Thin client / protocol SDKs (**future candidate**) | Potential **`Apache-2.0`** (requires owner & counsel review) | Lightweight protocol schemas or connector authoring SDKs to maximize ecosystem adoption | Permitted under Apache-2.0 |

> **Important legal boundary:** Separate repositories or HTTP APIs alone do **not** automatically establish legal independence from an AGPL-covered work. Any future `ee/` commercial license, FSL adoption, or permissive `Apache-2.0` SDK carve-out requires explicit owner approval and legal counsel review. No existing core code in this repository is carved out or restricted today.

---

## 3. Third-Party Components & Dependency Licenses

Glassgate depends on third-party open-source software and adapts retrieval/entity-scoring logic from Mem0 OSS (`Apache-2.0`) in `packages/memory`. All third-party components retain their original licenses and copyright notices; see [`NOTICE`](./NOTICE).

| Ecosystem | License categories | Notes |
| --- | --- | --- |
| TypeScript / Node.js (`pnpm`) | MIT, Apache-2.0, ISC, BSD-2/3-Clause, 0BSD, BlueOak-1.0.0 | Plus transitive `MPL-2.0` (`lightningcss`), `LGPL-3.0-or-later` (`@img/sharp-libvips-*` optional), `CC-BY-4.0` (`caniuse-lite`) — all compatible with `AGPL-3.0-only` |
| Python (`apps/firewall/`, `apps/memory-inference/`) | MIT, Apache-2.0, BSD-3-Clause | Default model weights (`Horizon-Labs/prompt-injection-guard-small`, `Snowflake/snowflake-arctic-embed-m-v2.0`) are `Apache-2.0`, and `hindsight-ai/hs-rerank-1` is `MIT` |
| Database (`infra/docker/Dockerfile.postgres`) | PostgreSQL License | `pgvector` 0.8.0 compiled on top of `postgres:17.4-alpine` |
| Swift (`apps/ios`, `apps/macos`) | Apple platform SDKs (System Libraries) | No external Swift Package Manager dependencies |
