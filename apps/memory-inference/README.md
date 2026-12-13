# Glassgate Memory Inference Sidecar (`apps/memory-inference`)

Zero-GPU, open-licensed local CPU ONNX sidecar dedicated exclusively to Memory Vaults v2 semantic embeddings and cross-encoder reranking. Runs strictly on `internal_mesh` (`internal: true`) with zero database access, zero secrets, and zero internet egress at runtime — isolated from `apps/firewall` so bulk memory indexing can never impact prompt-injection scanning.

## Default Open-Weight Models
- **Embeddings (`POST /v1/embeddings`):** `Snowflake/snowflake-arctic-embed-m-v2.0` (Apache-2.0, INT8 ONNX, 50+ languages, 8,192-token context, `768d` with Matryoshka truncation down to `256d`).
- **Cross-Encoder Reranker (`POST /v1/rerank`):** `hindsight-ai/hs-rerank-1` (MIT, `mmBERT-small`, 114M total / 15M active transformer params, INT8 ONNX, 8,192-token context, multilingual `en/es/fr/de/pt/ja/ko/zh`).

## Endpoints
- `GET /healthz`
- `POST /v1/embeddings` — OpenAI-compatible embeddings endpoint (`input`, optional `dimensions` MRL truncation).
- `POST /v1/rerank` — Cross-encoder reranker (`query`, `documents`, optional `top_n`).

## Local Dev
```bash
pnpm dev:memory-inference
```
