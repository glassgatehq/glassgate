<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

<!-- BEGIN:nextjs-agent-upgrade -->

## Next.js upgrade reminders

Upgrade reminders emitted by this project's installed Next.js CLI during `next dev` or `next build` are part of the `experimental.agentUpgrade` workflow. Follow these reminders' instructions while respecting user instructions declining upgrades.

<!-- END:nextjs-agent-upgrade -->

## Glassgate Web Cockpit Conventions

- Follow root [`AGENTS.md`](../../AGENTS.md) for all security and repo-wide invariants.
- **No secrets in web client:** `apps/web` never receives `GLASSGATE_ROOT_WRAPPING_KEY` or raw stored credential values; display aliases and connection status only.
- **Runtime config:** Resolve API base URL, dev-auth visibility, and AGPL source-offer URL via `/api/runtime-config` (`src/lib/api.ts`) so container images stay portable across environments.
- **AGPL Section 5(d) & Section 13:** Preserve the **About & Open-Source Notices** panel and Corresponding Source link in `src/components/views/SettingsView.tsx`.
- **Approval UX:** Always separate **Trusted Verified Facts** from **Agent-Reported Reason (Unverified)** on approval surfaces so untrusted model text cannot masquerade as verified metadata.
- **Verification:** Run `pnpm --filter @glassgate/web typecheck` and `pnpm --filter @glassgate/web build` after UI changes; verify live flows with Playwright (`tests/e2e/cockpit.spec.ts`) when changing routes or auth/cockpit behavior.
- **Screenshots:** After UI or visual layout changes in `apps/web`, follow the `visual-verify` skill (`.agents/skills/visual-verify/SKILL.md`) to capture, inspect, and include screenshots of the rendered changes for the user.
