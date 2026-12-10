# Glassgate Semantic Firewall Sidecar (`apps/firewall`)

Zero-GPU, Apache-2.0 local ONNX runtime for tool-output prompt-injection inspection and optional local System One decision scoring.

## Endpoints
- `GET /healthz`
- `POST /v1/inspect` — runs `Horizon-Labs/prompt-injection-guard-small` (141M, default) or `Horizon-Labs/prompt-injection-guard-base` (308M) ONNX with obfuscation normalization and 2048/512 windowed max-pooling.
- `POST /v1/systemone` — optional `StrandsAgents/strands-decider` endpoint when `GLASSGATE_DECIDER_MODEL` and `strands-decider` are installed.

## CPU Hardware Note
On older x86 CPUs lacking AVX-512 VNNI, set `GLASSGATE_ONNX_FILE=onnx/model.onnx` (FP32) or use `patronus-studio/wolf-defender-prompt-injection` `_x86` weight-only INT8 artifacts to prevent dynamic-INT8 accuracy degradation.
