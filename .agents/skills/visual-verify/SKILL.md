---
name: visual-verify
description: Capture and inspect live Playwright screenshots of Glassgate Web Cockpit UI changes (Overview, Live Map, Connected Apps, Skills, Agents, Approvals, etc.) and send them to the user after UI updates.
---

# Visual Verification & Screenshot Delivery

## When to Use

- Any change to `apps/web/` components, layouts, views, styles, or interactive flows (such as `OverviewView`, `GatewayTopology`, `ConnectionsView`, `SkillsView`, `AgentsView`, `ActivityView`, `ProfilesView`, `ApprovalsView`).
- Whenever the user asks for a screenshot or visual confirmation of UI changes.

## Prerequisites

- Built web app (`pnpm --filter @glassgate/web build`) or running dev server, plus PostgreSQL running locally (`pg_isready`).
- Playwright Chromium installed (`npx playwright install chromium` if missing).
- Use synthetic/demo workspace data only — **never** screenshot real credentials, production tokens, or personal data.

## Workflow

1. **Ensure the updated UI is built and served on loopback (`127.0.0.1`):**
   - Start an isolated `apps/api` (`allowDevAuth: true`) and `apps/web` (`next start` or `next dev`) on ephemeral loopback ports (or verify against the active dev server if it is already running the current build).
   - Authenticate using `/v1/auth/dev-session` (`founder@glassgate.local`) or the Playwright cookie context.
2. **Capture screenshots of every affected view & interactive state:**
   - Save PNGs to the session temp directory (for example `$TMPDIR/opencode/screenshots/`, never inside tracked repo directories).
   - Capture desktop (`1360x900`, `deviceScaleFactor: 2`) and, for responsive layout changes, mobile (`390x844`) views.
   - Include both the default view (e.g., `overview-live-map.png`) and any newly added interactive states (e.g., open `+` quick-add menus, detail sheets, warning banners).
3. **Inspect the captured screenshots before replying:**
   - Open each PNG with the `read` tool and visually check:
     - All nodes, labels, tool counts, and `+` buttons render without overlapping, clipping, or broken icons.
     - Status warnings (e.g., `Needs reconnect`, `Session expired`) and primary actions are clearly legible in the current theme.
     - No console or runtime errors occurred on the page.
4. **Clean up temporary data & processes:**
   - Stop any ephemeral `api` / `web` processes and remove any temporary seeded database records.
5. **Send the screenshots to the user:**
   - Include each verified screenshot in your final response (as a Markdown image embed pointing to the saved PNG path, along with the file path so the user can view it immediately).

## Escalation

Escalate to the owner before:
- Taking screenshots against a non-loopback or production environment.
- Committing any binary screenshot artifacts into the repository.
