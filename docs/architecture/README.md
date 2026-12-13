# Architecture Documentation

- **[System Architecture Overview](../../ARCHITECTURE.md)** — Components, trust boundaries, Mermaid diagrams, PostgreSQL RLS roles, Docker network topology, and extension points.
- **[User Flows & Screen-to-Route Feature Map](./USER_FLOWS_AND_FEATURE_MAP.md)** — Onboarding, OAuth 2.1 consent, Security Profiles, and Web Cockpit screen architecture.
- **[Product Feature Map](../PRODUCT-FEATURE-MAP.md)** — End-user mental model and shipped vs. upcoming gateway capabilities.
- **[Semantic & Content Tool Firewall Design](../security/SEMANTIC-FIREWALL-DESIGN.md)** — Layer 0 normalization, DLP/PII redaction, metadata-only taint tracking, and ONNX sidecar architecture.
- **[Memory Vaults v2 — PRD & Technical Specification](./MEMORY_VAULTS_V2_SPEC.md)** — Planned evolution of Memory Vaults: 5 behaviorally distinct memory types, dual-layer distilled + lossless verbatim source spans, Living Briefings, PostgreSQL + `pgvector` (`halfvec`) + recursive CTE Knowledge Graph, isolated `apps/memory-inference` ONNX sidecar (Arctic v2 embeddings + `hs-rerank-1` cross-encoder reranker), `STALE` Type II cascading invalidation, Recall X-Ray, 4-layer OWASP ASI06 defense (including Face ID `ask_read` step-up unlock), and universal zero-lock-in import/sync.
