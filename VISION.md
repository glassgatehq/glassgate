# Vision

**The AI you use will change. Your digital life shouldn't have to.**

## The Problem

AI models and assistants improve every few months, and people naturally switch between them—one for writing, another for software engineering, another for research, and a new release next quarter.

Yet today, every assistant expects you to rebuild your digital life from scratch:

- **Fragmented connectivity:** You paste API keys or authorize separate OAuth connectors across half a dozen AI apps, losing track of which assistant can read your inbox, push code, or touch production systems.
- **Trapped black-box memory:** Each AI vendor keeps its own opaque memory store. You rarely know what it remembered, what it retrieved, or how to take your context with you when you leave.
- **All-or-nothing access:** You face a poor trade-off—keep AI disconnected so it can barely help, or grant broad silent permissions and hope an indirect prompt injection inside an email or web page never tricks it into acting against your interests.

## The Glassgate Thesis

Glassgate is **not** another AI model or chat app. It is an independent, transparent control plane sitting between the AI tools you choose today (and tomorrow) and the digital life you already own.

1. **Connect once, switch AI freely:** Wire your accounts, remote MCP servers, and local developer tools into Glassgate once. Plug in Claude, Codex, OpenCode, Cursor, ChatGPT, or whatever comes next without re-sharing raw secrets or rebuilding workflows.
2. **Separate Spaces, clear boundaries:** Split personal life, work projects, and untrusted sandboxes into isolated Spaces with their own connections, Security Profiles, and PostgreSQL-enforced boundaries.
3. **Visible, portable memory:** Keep shared context human-readable, proposal-reviewed, scoped by workspace, pausable via Stateless Mode, and exportable in open formats (`JSON` and `Markdown`).
4. **Human authority on consequential actions:** Let routine scoped reads flow smoothly while pausing sensitive writes, untrusted taint-escalated actions, and Git commit signatures for explicit cryptographic approval from your trusted device.
5. **Instant stop:** When something looks wrong—or you simply want to disconnect an assistant—one action revokes an agent or triggers global lockdown across the gateway and your private local node.

## Why Open Source

Anything sitting between your AI tools and your accounts must never be a closed black box.

Building Glassgate in the open under `AGPL-3.0-only` ensures that anyone can inspect how credentials, policies, approvals, and memories are handled, self-host the entire control plane on infrastructure they control, and retain safety and portability without depending on a single AI vendor or proprietary subscription.
