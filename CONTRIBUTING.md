# Contributing to Glassgate

Thank you for your interest in contributing to Glassgate!

## Before You Start

- Read [`PRINCIPLES.md`](./PRINCIPLES.md), [`ARCHITECTURE.md`](./ARCHITECTURE.md), [`SECURITY.md`](./SECURITY.md), and [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).
- If you are using a coding agent, read [`AGENTS.md`](./AGENTS.md) and load the relevant skill under `.agents/skills/`.
- **Security vulnerabilities:** Do **not** open a public issue or PR for suspected security vulnerabilities—report them privately as described in [`SECURITY.md`](./SECURITY.md).
- **Licensing:** Contributions to this repository are currently received under `AGPL-3.0-only` (see [`LICENSING.md`](./LICENSING.md)). If the project introduces commercial dual licensing in the future, a counsel-reviewed CLA will be put in place before accepting external contributions under dual-licensed terms.

## Development Prerequisites

| Tool | Required Version | Used For |
| --- | --- | --- |
| Node.js | `>= 22.0.0` | API, Executor, Worker, Web Cockpit, shared packages |
| pnpm | `>= 9.15.0` | Workspace dependency management |
| PostgreSQL | `17+` (local or Docker) | Control-plane store, `FORCE RLS`, security & integration tests |
| Python 3 | `>= 3.11` (optional) | Local CPU ONNX Semantic Tool Firewall sidecar (`apps/firewall`) |
| Xcode + `xcodegen` | macOS only (optional) | Native SwiftUI `apps/ios` and `apps/macos` companions |

## Local Setup

```bash
git clone https://github.com/glassgatehq/glassgate.git
cd glassgate
cp .env.example .env
pnpm install
```

Configure a local PostgreSQL database (`glassgate_dev` or `glassgate_test`) and run migrations + verification:

```bash
export DATABASE_URL="postgresql://postgres:postgres@localhost:5432/glassgate_test"
pnpm db:migrate
pnpm db:seed
pnpm typecheck
pnpm test
pnpm test:security
pnpm test:integration
```

See [`docs/getting-started/quickstart.md`](./docs/getting-started/quickstart.md) for running the live Web Cockpit, API, Executor, and connecting your first MCP client.

## Finding a First Contribution

- Look for open issues labeled `good first issue` or `help wanted`.
- For new connectors, significant protocol changes, or architectural shifts, open a GitHub Discussion or issue first so we can align on security boundaries before you invest time writing code.
- Update [`ARCHITECTURE.md`](./ARCHITECTURE.md) for consequential changes to trust boundaries, storage schemas, or runtime topology.

## Coding & Security Conventions

1. **Strict TypeScript & Zod boundaries:** Validate external/API inputs with Zod schemas and share cross-service contracts via `@glassgate/contracts`.
2. **Preserve privilege separation:** Never pass `GLASSGATE_ROOT_WRAPPING_KEY` or secret ciphertext access to `apps/api` or `apps/web`. Keep all credential unwrapping in `apps/executor`.
3. **Preserve database RLS:** Execute every workspace-owned query inside `withWorkspaceTransaction()` using non-superuser roles (`glassgate_app`, `glassgate_worker`, `glassgate_executor`).
4. **Never bypass security controls in tests:** Do not disable auth, RLS, approval verification, SSRF checks, or firewall rules to make a test pass. Add deny-path regression tests for security-sensitive changes.
5. **Synthetic data only:** Never commit `.env` files, real tokens, APNs `.p8` keys, personal secret references, customer data, or local filesystem paths (`/Users/...`). Use reserved domains (`example.com`, `example.invalid`, `glassgate.local`).
6. **Keep docs accurate:** Update affected documentation under `README.md` or `docs/` in the same PR and verify links with `pnpm check:docs`.

## Branching & Pull Request Process

Glassgate uses **trunk-based development** on `main` (see [`docs/development/releasing.md`](./docs/development/releasing.md)):

1. Always branch from `main` using a short-lived descriptive branch (`feat/linear-issue-scope`, `fix/oauth-state-ttl`, `docs/tailscale-guide`).
2. Use Conventional Commits for PR titles (`feat(scope): ...`, `fix(scope): ...`, `security(scope): ...`, `docs: ...`, `chore: ...`)—PRs land via **Squash & Merge**, and PR labels feed GitHub's automated release notes (`.github/release.yml`).
3. Keep `main` always releasable: put large unfinished features behind a disabled-by-default flag or in a Draft PR, and keep database migrations strictly additive and forward-only.
4. Add user-facing changes under `## [Unreleased]` in [`CHANGELOG.md`](./CHANGELOG.md).
5. Run the verification suite locally before opening your PR:
   ```bash
   pnpm typecheck
   pnpm lint
   pnpm build
   pnpm test
   pnpm test:security
   pnpm test:integration
   pnpm check:docs
   pnpm check:hygiene
   pnpm release:check
   ```
6. Fill out `.github/pull_request_template.md` completely—including exact commands run, test outcomes, security impact, and UI screenshots (using synthetic data only) for frontend changes.
7. Keep PRs focused and small so reviewers can inspect security boundaries carefully.
