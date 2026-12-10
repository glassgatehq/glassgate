# Glassgate Design Principles

These principles guide architectural decisions, security trade-offs, and product scope across Glassgate.

## 1. Provider Neutrality
Glassgate does not lock you into a single model provider, chat interface, or AI harness. It speaks open protocols (MCP Streamable HTTP, OAuth 2.1 + PKCE, WebAuthn) so you can use multiple AI clients side by side and switch freely as better models emerge.

## 2. Least Privilege & Default Deny
Unknown tools, actions, and destinations are denied by default. Permissions are scoped per Space, Security Profile, connected app, and individual tool. Deny and lockdown rules always override allow rules, and agents can never expand their own privileges.

## 3. User Control Over Consequential Actions
Read-only context should be effortless; irreversible writes and sensitive disclosures belong under explicit human authority. Approval surfaces always separate **Trusted Verified Facts** from **Agent-Reported Reasons (Unverified)** so an untrusted model cannot spoof what is being authorized.

## 4. Context & Credential Portability
Your memories, instructions, and connection topology belong to you—not to an assistant vendor. Memories are inspectable, exportable (`JSON` / `Markdown`), and optional (Stateless Mode). Credentials stay inside isolated envelope-encrypted storage and are never returned to AI models.

## 5. Transparent, Honest Security
Trust is earned through inspectable architecture, automated security regression tests, and honest statements of limitations—never hype. We document exact trust boundaries, never claim complete prompt-injection immunity or zero-knowledge where plaintext processing occurs, and never substitute probabilistic classifiers for deterministic authorization.

## 6. Secure Defaults & Fail-Closed Design
Every security boundary fails closed: expired approvals, mismatched operation digests, stale security epochs, unregistered OAuth redirects, SSRF/redirect attempts, and missing database tenant context all reject execution rather than falling back silently. Development conveniences (`GLASSGATE_DEV_AUTH`) are strictly loopback-only and disabled in production.

## 7. Local & Self-Hosted Viability
The open-source core must remain genuinely useful on your own hardware without mandatory proprietary cloud services, license keys, or invasive telemetry. Any usage telemetry must be strictly non-sensitive, metadata-only, and easy to opt out via environment flags (`GLASSGATE_TELEMETRY=false` or `DO_NOT_TRACK=1`). Optional managed services exist for convenience, never as a paywall around baseline safety, privacy, or revocation.
