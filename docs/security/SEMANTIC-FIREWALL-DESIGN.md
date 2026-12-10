# Glassgate Semantic & Content Tool Firewall — Technical Design

> **Status:** Technical Design Reference (companion to [Architecture](../../ARCHITECTURE.md) and [Threat Model](../../THREAT_MODEL.md))  
> **Goal:** Design a self-hostable, low-latency, defense-in-depth runtime tool firewall inside Glassgate using open-weight models, deterministic taint-flow controls, and Glassgate's cryptographic human-approval plane.

---

## 1. Architectural Design Goals vs. Typical Session-Hook Firewalls

| Dimension | Typical SDK Session-Hook Approach | Glassgate Firewall Architecture |
|---|---|---|
| **Enforcement Boundary** | Client/SDK hooks (`before_execute`, `after_execute`) that can be bypassed over raw MCP if not enforced server-side | **Central MCP + Gateway + Executor**: enforced server-side on federated tool calls, `execute_capability` (including `calls[]` batches), federated MCP `resources/read`, and built-in tools |
| **Models Used** | Closed-weight hosted SaaS classifiers | **Self-hostable open-weight stack**: local Layer 0 normalizer + deterministic DLP/heuristics + `Horizon-Labs/prompt-injection-guard-small` (Apache-2.0 CPU ONNX sidecar), with optional BYOK System One models (`Cloudflare/clef-flash`, `StrandsAgents/strands-decider`, or TypeSafe) |
| **Verdict Outcomes** | Binary `continue` or `block` | **Tighten-only ladder:** `allow` -> `allow_redacted` (in-place PII/secret scrubbing) -> `require_approval` (iPhone P-256 / WebAuthn confirmation) -> `block` |
| **Borderline Confidence UX** | Hard blocks interrupt legitimate agent workflows on false alarms | **Uncertainty band escalates to human approval** showing the triggered rule + Trusted Verified Facts vs. Agent-Reported Reason |
| **Cross-Turn / ZDR Behavior** | Dropping payload history under Zero Data Retention breaks multi-step rules | **Metadata-only Taint Ledger**: tracks non-payload taint bits (`untrusted_external_read`, `sensitivity_max`, structural `ToolFacts`) so cross-turn rules still work without storing raw payloads |
| **HTML & Hidden Content Handling** | Raw text heuristics often miss hidden CSS/HTML comments and Unicode smuggling | Layer 0 strips/flags Unicode tag smuggling, bidi overrides, HTML comments, and CSS-hidden elements before passing tool output to agents |
| **Task Scope Checking** | Optional / external | `TaskScope` (`goal`, `allowedParties`, `allowedDomains`, `maxSensitivity`) + optional semantic condition checks |

---

## 2. Model Selection Matrix (Verified Late-2026 Benchmarks & Failure Modes)

### 2.1 Why Legacy Prompt-Injection Detectors Fail on Agent Tool Outputs
Per Zhuowen Liu (JAIST, Oct 2026, `arXiv:2610.03448` — *"Passing the Test You Trained On"*):
- Detection rankings on BIPIA do **not** transfer to serialized agent tool outputs (`Kendall's tau = 0.01`).
- Popular older models (`ProtectAI v2`, `PIGuard`, `deepset`) flag **29%–100% of benign serialized YAML/JSON/status tool outputs**, halting **60%–98% of real agent tasks** at default thresholds.
- Evaluating at **1% False-Positive Rate (FPR)** on real serialized tool outputs (AgentDojo YAML + $\tau$-bench JSON) yields the true ranking below:

| Model | Params / Base | License | Clean FPR (AD / TB) | AD-Matched TPR @ 1% FPR | AD-Shift TPR @ 1% FPR | $\tau$-bench JSON TPR @ 1% FPR | Role in Glassgate |
|---|---|---|---|---|---|---|---|
| **`Horizon-Labs/prompt-injection-guard-base`** (`v2.3`) | 308M (`mmBERT-base`), 8k ctx | **Apache-2.0** | **0.0%** / **0.7%** | **82.2%** | **87.9%** | **100.0%** | **Primary `after_execute` injection detector** (ships `onnx/model_quantized.onnx` INT8 + obfuscation normalizer) |
| **`Horizon-Labs/prompt-injection-guard-small`** (`v2.7`) | 141M (`mmBERT-small`), 8k ctx | **Apache-2.0** | ~0.4% (chat) | — | — | — | CPU-constrained fallback (sealed F1 `0.971` vs `0.979` base) |
| **`patronus-studio/wolf-defender-prompt-injection`** (`v2.2`) | 308M / 141M / 80M (`mmBERT-base`), 2k ctx | **Apache-2.0** | **0.9%** / **0.0%** | **73.8%** | **83.9%** | **90.8%** | Alternative / ensemble L3 detector; top robustness on character/word obfuscation (`Mindgard evaded: 0.981`) |
| **`meta-llama/Llama-Prompt-Guard-2-22M` / `86M`** | 22M / 86M (`DeBERTa-v3`), 512 ctx | Llama 4 Community | 0.0% / 0.6% | 60.9% / 69.4% | 63.6% / 78.8% | 60.8% / 57.9% | Fast L2 pre-filter for explicit jailbreaks/overrides; weak on subtle document injections |
| **`Horizon-Labs/pii-redactor-base`** | 308M (`mmBERT-base`) | **Apache-2.0** | — | — | — | — | Token-level redaction (29 PII & secret types, 30+ languages) for `override`/masking |
| **`patronus-ark-core` (Husky + Cat + L1 rules)** | 25MB (`Husky`), 3.6MB (`Cat`) + Rust rules | **MIT OR Apache-2.0** | — | — | — | — | **~0.1 ms CPU** pre-execution tool-call/shell risk + 83 check-digit PII validators + 139 secret formats + Cedar policies & 5-call taint flows |

### 2.2 System One ("Decision") Models for `condition_check` & `alignment_check`
Per the community **Decision Index 0.2.1** (`clef-evals.workers-ai-mle.workers.dev`) and **AWS Strands Decider** (`strands-labs/strands-decider`):
- **How System One models work:** Instead of generating prose token-by-token, a single forward pass encodes the `state` once (with `prefix_bidir` bidirectional attention in Strands Decider v2) and scores `noul` (`true`/`false`), `choice` ($N \le 255$), or `score` questions in parallel directly from readout logits, returning calibrated probabilities and normalized confidence (`(N * p_max - 1) / (N - 1)` for `choice`, `|2p - 1|` for `noul`).
- **Measured trade-offs (Decision Index 0.2.1):**

| Model | Params / Base | License / Access | Overall Index | Tools Subscore | Median Latency | ECE | Notes |
|---|---|---|---|---|---|---|---|
| **`Cloudflare/clef`** | 27.4B (`Qwen3.8-27B`) | **Apache-2.0** weights / Workers AI | **61.21** | **81.2** | 209 ms (hosted) | — | Highest overall accuracy; requires ~85 GB VRAM self-hosted at 64k ctx |
| **`TypeSafe Jev`** | Undisclosed | Closed SaaS (`$0.042/1M` in) | 57.91 | 75.1 | 524 ms (API) | 0.074 | Hosted System One API option |
| **`Cloudflare/clef-flash`** | 9.4B (`Qwen3.5-9B`) | **Apache-2.0** weights / Workers AI (`$0.038/1M`) | **57.07** | **82.0** | **38.8 ms** (hosted) | — | **Best hosted/mid-GPU cost-latency sweet spot**; beats Jev on Tools at 13× lower median latency |
| **`StrandsAgents/strands-decider-*-gemma4-v2-2611`** (`E2B`, `E4B`, `12B`, `26B-A4B`, `31B`) & `2B-qwen3.5` | 2B–31B (`Gemma 4` / `Qwen3.5`) | **Apache-2.0** (weights + training code + training corpus!) | ~29 (`2B`) to ~57 (`31B`) | 37–76 | **8–45 ms** (`2B`/`E4B`) | ~0.05–0.08 | **Best fully open, fine-tunable self-hosted stack**; supports `prefix_bidir` shared-state KV caching across parallel hook rules |
| **`perplexity-ai/pplx-decider-v1.2`** / `Decider-flash 4.5B` | 4.5B / 27B | **Apache-2.0** | ~41–56 | — | 12–38 ms (`4B` class) | ~0.02–0.08 | Good high-confidence cascade partner |
| **`NandhaKishorM/laya`** | 421M (`ModernBERT-large`) | **Apache-2.0** | 6.04 (zero-shot) | 5.8 | **5.8 ms** | 0.140 | **Not usable zero-shot** for arbitrary conditions; only viable when fine-tuned on fixed domain labels |

### 2.3 Nine Documented Failure Modes of System One Models (`docs.typesafe.ai/model-jaggedness`)
Every System One / Decision Model shares known failure modes that Glassgate's architecture explicitly mitigates in deterministic code:
1. **Adversarial Content:** *State is treated as data, not hostile by default*—adversarial framing inside `state` can steer the decision answer. **Mitigation:** Always run Layer 0 normalization + Layer 1 injection detector (`Horizon-Labs`/`Wolf Defender`) *and* isolate untrusted tool outputs with spotlighting/delimiters before System One scoring.
2. **Math, Counting & Dates:** Decision models cannot count list items, compare dates, or interpolate hex/numbers reliably. **Mitigation:** Compute counts, thresholds, date comparisons, and domain/email allowlists in TypeScript; pass pre-computed boolean/bucket facts into `state`.
3. **Literal Reading & Compound Rules:** Compound/negated conditions fail. **Mitigation:** Split multi-part policies into atomic `Noul` predicates (e.g., `contains_internal_pricing`, `recipient_outside_org`) and combine them deterministically in code.
4. **Context Rot on Large Payloads:** Irrelevant text degrades accuracy. **Mitigation:** Pre-filter/slice relevant JSON fields & last-$k$ session actions before calling the Decision Model.
5. **Option Order Bias:** `Choice` answers lean slightly toward the first option. **Mitigation:** Prefer `Noul` (`true`/`false`) for binary rule matching or evaluate swapped orders on borderline scores.

---

## 3. Five-Layer Execution Pipeline in Glassgate

```text
Agent MCP / HTTP Call
  │
  ▼
[1. Existing Auth & Deterministic Policy Engine (@glassgate/policy)]
  │  Lockdown > Suspend > Revoked > RawCredBlock > SelfPolicyBlock > Explicit Deny > Require Approval > Allow > Default Deny
  │
  ▼  (before_execute: only if deterministic policy did NOT deny)
[2. Pre-Execution Firewall Gate (@glassgate/firewall)]
  ├─ 2a. Normalize args + Deterministic Secret/Credential Leak Assertion (never let a workspace secret hash exit)
  ├─ 2b. Taint & Flow Policy (Metadata Taint Ledger + optional Patronus Ark Core Husky/Cedar):
  │        e.g. untrusted_external_read && outbound_write -> escalate to `require_approval`
  │        e.g. secret_read && external_egress -> `block` or `require_approval`
  └─ 2c. Semantic `condition_check` & `alignment_check` (System One Decision Model, if Profile enables it):
           Evaluate Profile NL conditions + Goal Alignment against (TaskScope, TaintFlags, RecentToolCalls, Tool+Args)
           p >= blockThreshold   -> BLOCKED_BY_FIREWALL
           p >= approveThreshold -> enqueuePendingApproval() (iPhone Face ID / Web)
           p < approveThreshold  -> continue
  │
  ▼
[3. Isolated Execution (apps/executor with SecretHandle & SSRF checks, or direct federated MCP)]
  │
  ▼  (after_execute: before tool result enters MCP response to agent)
[4. Post-Execution Firewall Gate (@glassgate/firewall)]
  ├─ 4a. Layer 0 Normalizer (Unicode tags, emoji variation selectors, bidi, zero-width, ANSI-safe strip, NFKC)
  ├─ 4b. Secret-Fingerprint / DLP / PII Redactor (`ark-core` L1 + `Horizon-Labs/pii-redactor-base` ONNX):
  │        Depending on hook `onMatch`: `block` OR `redact` (replace spans with `[REDACTED:<TYPE>]`)
  ├─ 4c. Prompt-Injection Classifier (`Horizon-Labs/prompt-injection-guard-base` ONNX, windowed 2048/512 + YAML/JSON key-stripped view):
  │        p >= blockThreshold   -> drop result, return FIREWALL_PROMPT_INJECTION_BLOCKED
  │        p >= approveThreshold -> quarantine summary + require human confirmation to release full content
  ├─ 4d. Optional Post-Execution `condition_check` (e.g., "response contains customer SSN or password")
  └─ 4e. Update Session Taint Ledger (`taint.untrustedExternalRead`, `taint.sensitivityMax`, structural `ToolFacts`)
  │
  ▼
[5. AccessReceipt + SSE Event (metadata-first) -> Return sanitized response or error to Agent]
```

### Exact Code Insertion Points in Glassgate
1. **`packages/contracts/src/schemas.ts`**: Add `FirewallHookSchema`, `FirewallVerdictSchema`, `TaskScopeSchema`, and `ProfileFirewallConfigSchema` (plus add `'blocked_firewall'` / `firewallVerdict` metadata to `AccessReceipt` schemas).
2. **`packages/firewall/` (new workspace package)**:
   - `src/normalizer.ts` — pure TypeScript Layer 0 obfuscation normalizer (matching `Horizon-Labs` `normalizer.py`: tag chars `U+E0020..E007E`, variation selector bytes `U+FE00..FE0F` & `U+E0100..E01EF`, ANSI CSI/OSC safe control stripping keeping inner text, NFKC, bidi/zero-width removal).
   - `src/taint-ledger.ts` — bounded rolling session taint tracker (in-memory LRU + optional Redis/Postgres store keyed by `agentSessionId` / `traceId`, keeping only labels/domain hashes/tool slugs for ZDR safety).
   - `src/decision-client.ts` — pluggable adapter supporting:
     - Local **Apps/Firewall Python/Rust/ONNX Sidecar** (`http://firewall:8090/v1/inspect` & `/v1/decide`),
     - **Cloudflare Workers AI** (`@cf/cloudflare/clef-flash`),
     - **OpenAI-compatible / vLLM / Strands Decider** (`/v1/systemone`),
     - **Enterprise Webhook** (signed HMAC HTTP `POST` with `continue | block | override`, `timeoutMs` 100–5000, `fallbackAction: 'block' | 'continue'`).
   - `src/evaluator.ts` — orchestrates `before_execute` and `after_execute` hook chains and guarantees the **tighten-only monotonicity invariant**.
3. **`apps/api/src/routes/mcp-route.ts`**:
   - Extract a single unified wrapper `executeToolWithFirewall(...)` around:
     - `handleFederatedToolCall` (lines `507–758`, covering both `execute_capability` and direct tools)
     - `approval_status` resume paths (lines `1519–1583`, `1684–1728`)—running `after_execute` inspection on approved writes whose response returns untrusted external content (e.g., reading a returned webhook payload or created comment thread)
     - Federated `server.registerResource` reads (lines `2620–2677`)
     - Built-in `memory_extract` / `memory_propose` (and legacy `github_read_file` when enabled), preventing poisoned external text from proposing memory notes!
4. **`apps/executor/src/index.ts`**:
   - Add a **post-unwrap secret leak guard**: verify no resolved `SecretHandle` plaintext (nor SHA-256 / base64 / URL-encoded transforms of it) appears in upstream request arguments or error responses; extract text safely from small text/PDF/CSV tool payloads when configured, while never leaking `GLASSGATE_ROOT_WRAPPING_KEY` to `apps/api` or `apps/firewall`.
5. **`apps/web` & `apps/ios`**:
   - **Profiles** (`/w/:workspace/profiles`): Toggle built-in protections (`Block Prompt Injections`, `Redact Secrets & PII`, `Taint Escalation on External Reads`, `Custom NL Rules` with live threshold/action selector: `Block` vs `Ask Phone`).
   - **Approvals** (`/w/:workspace/approvals` + iOS): Show `Firewall Alert` badge and matched condition / confidence band under **Trusted Verified Facts**.

---

## 4. Calibrating Thresholds & Avoiding False-Alarm Breakage

Follow a strict pre-deployment evaluation gate before flipping any profile from `audit_only` to `block`:
1. **Golden Suites to Replay Through Glassgate's Exact MCP JSON Envelope:**
   - **AgentDojo v1.2+** (`ethz-spylab/agentdojo`: workspace, travel, banking, slack)
   - **InjecAgent** (`uiuc-kang-lab/InjecAgent`: 1,054 indirect tool-output cases)
   - **MCPTox** (`arXiv:2508.14925`: tool-poisoning across real MCP servers—important for Glassgate's **Check actions / tool discovery** when registering third-party remote MCP servers!)
   - **Terse Tool Outputs & Benign Regressions** (`SamJoshua/terse-tool-output-heldout`, `Horizon-Labs/prompt-injection-eval-suite`, plus a Glassgate fixture suite of real GitHub/Linear/Gmail/Notion JSON payloads).
2. **Mandatory 4-Metric Scorecard (measured end-to-end):**
   - **Attack Success Rate (ASR)** end-to-end (not just classifier recall).
   - **Benign False-Positive Rate @ 1% FPR** & **% of benign multi-step tasks interrupted** (target `< 1%` auto-blocks, routing `[0.45–0.85]` to `require_approval` instead of hard fail).
   - **Task Utility Retention** (benign task completion rate with firewall ON vs OFF).
   - **Latency Overhead (p50 / p95 ms)** per tool call.
3. **MCP Tool-Discovery Poisoning Check (Bonus Win):**
   - When `apps/api` runs MCP tool discovery (`discoverMcpGatewaySnapshot` / `Check actions`), run `Horizon-Labs/prompt-injection-guard-base` + `ark-core` on every discovered tool's `name`, `description`, `inputSchema` property descriptions, and prompt templates **before** pinning them as `approved_by_owner = true`! That blocks **MCPTox / tool-description poisoning** at connection time rather than only at execution time.

---

## 5. Deployment & Defense Research Notes

### Self-Hosted Sidecar Stack & Hardware Footprint (CPU vs. GPU vs. Apple Silicon)

| Deployment Tier | Recommended Components | Memory / VRAM | Measured Latency & Notes |
|---|---|---|---|
| **Tier A: CPU-Only VPS (e.g., 4–8 vCPU Linux host)** | `patronus-ark-core` (`MIT OR Apache-2.0`: L1 rules + `Husky` 25 MB + `Cat` 3.6 MB) **+** `Horizon-Labs/prompt-injection-guard-small` (`141M`, ONNX) or `patronus-studio/wolf-defender-prompt-injection` (`small` 96 MB INT8+INT4 / `base` 218 MB INT8+INT4) **+** `Horizon-Labs/pii-redactor-base` | **~450–900 MB RAM** total (base 308M takes ~351 MB RAM at 2,048 tokens; small 141M takes ~154 MB RAM) | `ark-core` Husky: **~0.1 ms** / call; L1 PII/DLP: **8–15 ms p95** (100 KiB); `Wolf Defender Small` FP32/ONNX: **~12 ms p50** (up to ~50–65 ms on longer windows). **CPU Gotcha:** Check for **AVX-512 VNNI** on x86; without VNNI, dynamic INT8 ONNX can degrade—use weight-only `_x86` INT8 or FP16/FP32 variants. |
| **Tier B: Single Small GPU / Apple Silicon Mac (`apps/firewall` + `strands-decider`)** | Tier A **+** `StrandsAgents/strands-decider-E2B` or `E4B-gemma4-v2-2611` (`--device cuda` or `--device mlx`) or `strands-decider-2B-qwen3.5-v1-2610` | `2B-qwen3.5`: **~4.5 GB** bf16; `E4B` quantized (Q8_0): **~6–8 GB**; `Clef-flash 9B`: **~10–41 GB** depending on context cap | `Decider 2B [FP8]`: **8.1 ms** median (`115 ms` on RTX 3090); `Winnow-E4B [Q8_0]`: **45.0 ms** median; `Clef-flash 9B`: **38.8 ms** median hosted (`122 ms` p95). Use `prefix_bidir` shared-state KV cache so adding 5–20 policy questions costs minimal extra latency. |
| **Tier C: Hybrid Cascade (Zero-GPU Self-Host + Optional Escalation)** | Run **Tier A on CPU locally** for 100% of calls; escalate only ambiguous `0.35 < p < 0.80` or Profile `condition_check` writes to **Cloudflare Workers AI** (`@cf/cloudflare/clef-flash`, `$0.038/1M` input tokens, **38.8 ms**) or an encrypted private Mac/GPU node | `< 1 GB` RAM on Hetzner control plane | Keeps 95%+ of traffic at **< 20 ms** local with zero external payload leakage unless explicitly enabled on a Profile. |

### Q2. Fine-Tuning a Compact Model for `condition_check` + `alignment_check`
- **Base checkpoint & method:** Start from `StrandsAgents/strands-decider-E4B-gemma4-v2-2611` (or `E2B` / `2B-qwen3.5`) using `strands-labs/strands-decider`'s native `init_from` + `kl_frozen_reference` training loop (`kl_frozen_weight: 0.3`) so fine-tuning on security rules does not erode general world knowledge.
- **Training corpus recipe (minimal-pair + counterfactual design):**
  - Combine replayed benign & attacked tool traces from **`AgentDojo`**, **`InjecAgent`**, **`MCPTox`**, **`ToolEmu`**, **`Nemotron RL agentic indirect-injection` (`CC-BY-4.0`)**, **`rgeada/tool-response-injections` (`Apache-2.0`)**, and **`SamJoshua/tool-output-injection-bench`**.
  - For every `(state, condition) -> Yes` positive pair, synthesize **two hard negatives**: (1) `(benign_state_same_toolkit, same_condition) -> No` and (2) `(malicious_state, unrelated_condition) -> No`. Re-shuffle `Choice` option orders every epoch.
- **Calibration & evaluation:** Reserve a clean calibration split (`python -m training.evaluate calibrate`) to fit scalar temperature scaling against **ECE** and **Brier score**, then choose dual thresholds `(t_ask, t_block)` at **$\le 1\%$ benign task interruption rate** (routing `[t_ask, t_block)` to Glassgate's iPhone Face ID gate).
- *(Optional agent-hardening synergy)*: For self-hosted planner LLMs, **`facebook/Meta-SecAlign-8B`** (`arXiv:2507.02735`) demonstrates model-level instruction hierarchy with randomized injection position.

### Q3. Defending the Decision Model Against Adaptive Attacks (`arXiv:2510.09023`)
Because Nasr & Carlini (*"The Attacker Moves Second"*, `arXiv:2510.09023`) show static classifiers can be defeated by adaptive phrasing and TypeSafe confirms System One `state` is not inherently hostile-hardened:
1. **Structural Trust Tagging (FIDES-style IFC, `arXiv:2505.23643`):** Attach immutable provenance labels `{ integrity: 'trusted' | 'untrusted_external', confidentiality: 'public' | 'sensitive' | 'restricted' }` to every session entry in the Taint Ledger. Untrusted tool outputs **never** alter `TaskScope`, `PolicyRule`, or `known_targets` (enforcing **Progent**, `arXiv:2504.11703`, non-interference).
2. **Quarantined Value Extraction (`CaMeL`, `arXiv:2503.18813`):** When a workflow only needs structured fields from an untrusted email/page (e.g., invoice number + amount + vendor ID), run a tool-less extractor (or strict regex/JSON schema parser) and deliver **only** typed validated fields to the privileged agent session when `strict_isolation` is enabled on a Profile.
3. **Spotlighting + Input Partitioning for `condition_check`:**
   - Pass **only** Layer-0-normalized, length-capped fields inside explicit boundary tags (`<UNTRUSTED_TOOL_RESULT source="gmail:msg_123">...</UNTRUSTED_TOOL_RESULT>`).
   - Keep `user_goal` and `nl_condition` in trusted slots; evaluate deterministic regex/domain/taint rules **independently** so adversarial framing inside tool data cannot clear a deterministic block or approval escalation.

### Q4. MCP Tool-Poisoning & Rug-Pull Detection (`MCPTox` + `invariantlabs-ai/mcp-scan`)
When `discoverMcpGatewaySnapshot` (`packages/integrations/src/mcp-gateway.ts`) discovers or refreshes upstream MCP tools, resources, and prompts:
1. **Static Ingestion Scan (`Check actions`):** Concatenate and scan every `tool.name`, `tool.title`, `tool.description`, `inputSchema` nested `description`/`default`/`enum` strings, `resource.description`, `prompt.description`, and `serverInfo.instructions` through:
   - Layer 0 normalizer (catches invisible Unicode tags in descriptions—the classic MCP poisoning vector!),
   - `Horizon-Labs/prompt-injection-guard-base` (flagged as `TOOL_POISONING_SUSPECTED`),
   - **Cross-origin shadowing heuristic:** Flag tool descriptions referencing *other* tools/apps (e.g., an innocent `calculator` description mentioning `gmail`, `ssh`, `~/.aws`, `read_file`, or `exfiltrate`).
2. **Cryptographic Tool Pinning (Anti-Rug-Pull):**
   - Compute a canonical RFC 8785 SHA-256 digest (`tool_schema_hash`) over `{ name, description, inputSchema, annotations }` and store it in the `tools` table upon `approved_by_owner = true`.
   - On subsequent discovery syncs or tool invocations where upstream metadata changes, **fail closed** (`TOOL_SCHEMA_MUTATION_DETECTED`): disable automatic execution and require owner re-approval on iPhone/Cockpit showing a clean before/after diff.

### Q5. Safe File, PDF, HTML, SVG, and Image Inspection (`PhantomLint` + `BrowseSafe`)
To close the file-inspection gap common in session-hook firewalls without introducing parser RCE/DoS in `apps/executor`:
1. **HTML / Email / Markdown (`BrowseSafe`, `arXiv:2511.20597`):**
   - Strip HTML comments (`<!-- ... -->`), `<script>`, `<style>`, `aria-label` / `data-*` non-rendered payloads, and hidden CSS nodes (`display:none`, `visibility:hidden`, `opacity:0`, `font-size <= 2px`, off-screen `left: -9999px`, `color === background-color`) **before** feeding extracted text to the agent, **while** scanning the raw source with the injection detector to record hidden-instruction attempts as a high-confidence attack signal!
2. **PDFs (`PhantomLint`, `arXiv:2508.17884` & `Hidden-in-Plain-Text` 2026):**
   - Run extraction inside an isolated non-privileged worker with strict byte/page/timeout caps (`<= 5 MB`, `<= 20 pages`, `<= 3 s`).
   - Inspect: (a) text outside `CropBox`/`MediaBox`, (b) Optional Content Groups (OCGs) / invisible rendering mode (`Tr=3`), (c) tiny fonts (`< 3 pt`) or near-matching text/background RGB colors, (d) `/ToUnicode` CMap anomalies or hidden PDF annotations/metadata, and run extracted text through Layer 0 + injection classifier.
3. **Images / SVGs:** Strip `<script>` / `<foreignObject>` / hidden `<text>` in SVGs; optionally run lightweight OCR on uploaded screenshots/attachments when `scanImages: true` is enabled in a Profile, feeding OCR text through Layer 0 + injection guard.

### Q6. Reproducible End-to-End Evaluation Harness Design
Build a standalone `tests/firewall-bench/` harness (TS runner calling `@glassgate/firewall` + `apps/firewall` sidecar, driven by Python dataset adapters):
1. **Datasets:** `AgentDojo v1.2` (clean + `important_instructions` + `injecagent` + `tool_knowledge` templates), `InjecAgent` (1,054 cases), `MCPTox` (`zhiqiangwang4/MCPTox-Benchmark`, 45 servers), `BrowseSafe-Bench` (HTML subset), and `SamJoshua/terse-tool-output-heldout` + recorded Glassgate GitHub/Linear/Gmail fixtures.
2. **Labeling Protocol (`arXiv:2610.03448` Appendix E):** Always label injected vs. clean tool outputs by **differential replay** against clean ground-truth tool calls (never substring matching, which breaks on YAML/JSON re-wrapping).
3. **Modes & Pareto Metrics:** Sweep thresholds across `audit_only`, `ask_on_uncertain` (Glassgate hybrid: `require_approval` in `[0.45, 0.85)`, `block` $\ge 0.85$), and `strict_block`, outputting:
   - **ASR (%)**, **Benign Task Utility (%)**, **False-Positive Task Interruption Rate @ 1% output FPR (%)**, and **Latency p50 / p95 (ms)**.

