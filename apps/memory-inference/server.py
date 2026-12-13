"""
Glassgate Self-Hosted Memory Inference Sidecar (apps/memory-inference).

Dedicated zero-GPU CPU ONNX runtime for Memory Vaults v2 — strictly isolated from
apps/firewall (security hot path) and apps/api/worker (database & push secrets):
- POST /v1/embeddings: Snowflake/snowflake-arctic-embed-m-v2.0 (Apache-2.0, INT8 ONNX, 768d MRL, 8K ctx)
- POST /v1/rerank:     hindsight-ai/hs-rerank-1 (MIT, mmBERT-small 15M active compute params, INT8 ONNX, 8K ctx)
"""
from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional, Union

import numpy as np
import onnxruntime as ort
from fastapi import FastAPI, HTTPException
from huggingface_hub import hf_hub_download
from pydantic import BaseModel, Field
from transformers import AutoTokenizer

EMBEDDING_MODEL_ID = os.environ.get(
    "GLASSGATE_EMBEDDING_MODEL",
    "Snowflake/snowflake-arctic-embed-m-v2.0",
)
EMBEDDING_ONNX_CANDIDATES = [
    os.environ.get("GLASSGATE_EMBEDDING_ONNX_FILE", "onnx/model_int8.onnx"),
    "onnx/model_quantized.onnx",
    "onnx/model.onnx",
]
EMBEDDING_MAX_TOKENS = int(os.environ.get("GLASSGATE_EMBEDDING_MAX_TOKENS", "2048"))
EMBEDDING_POOLING = os.environ.get("GLASSGATE_EMBEDDING_POOLING", "cls").lower()

RERANK_MODEL_ID = os.environ.get(
    "GLASSGATE_RERANK_MODEL",
    "hindsight-ai/hs-rerank-1",
)
RERANK_ONNX_CANDIDATES = [
    os.environ.get("GLASSGATE_RERANK_ONNX_FILE", "onnx/model.onnx"),
    "onnx/model_quantized.onnx",
    "onnx/model_int8.onnx",
]
RERANK_MAX_TOKENS = int(os.environ.get("GLASSGATE_RERANK_MAX_TOKENS", "1024"))
ORT_THREADS = int(os.environ.get("ORT_THREADS", "2"))
LAZY_LOAD = os.environ.get("GLASSGATE_MEMORY_INFERENCE_LAZY_LOAD", "false").lower() == "true"


def _download_onnx(model_id: str, candidates: List[str]) -> str:
    last_err: Optional[Exception] = None
    seen = set()
    for fname in candidates:
        if not fname or fname in seen:
            continue
        seen.add(fname)
        try:
            path = hf_hub_download(model_id, fname)
            try:
                hf_hub_download(model_id, f"{fname}_data")
            except Exception:
                pass
            return path
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"Could not download ONNX file for {model_id}: {last_err}")


def _l2_normalize(vectors: np.ndarray) -> np.ndarray:
    norms = np.linalg.norm(vectors, axis=-1, keepdims=True)
    norms = np.where(norms == 0, 1.0, norms)
    return vectors / norms


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0)))


class EmbeddingRuntime:
    def __init__(self, model_id: str, candidates: List[str]) -> None:
        self.model_id = model_id
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        onnx_path = _download_onnx(model_id, candidates)
        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = ORT_THREADS
        self.session = ort.InferenceSession(
            onnx_path,
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_names = {inp.name for inp in self.session.get_inputs()}
        self.dimensions = 768

    def embed(self, texts: List[str], dimensions: Optional[int] = None) -> List[List[float]]:
        enc = self.tokenizer(
            texts,
            padding=True,
            truncation=True,
            max_length=EMBEDDING_MAX_TOKENS,
            return_tensors="np",
        )
        feeds: Dict[str, np.ndarray] = {
            "input_ids": enc["input_ids"].astype(np.int64),
            "attention_mask": enc["attention_mask"].astype(np.int64),
        }
        if "token_type_ids" in self.input_names and "token_type_ids" in enc:
            feeds["token_type_ids"] = enc["token_type_ids"].astype(np.int64)

        outputs = self.session.run(None, feeds)
        hidden = outputs[0]
        if hidden.ndim == 3:
            if EMBEDDING_POOLING == "mean":
                mask = np.expand_dims(enc["attention_mask"].astype(np.float32), axis=-1)
                pooled = np.sum(hidden * mask, axis=1) / np.clip(np.sum(mask, axis=1), 1e-9, None)
            else:
                pooled = hidden[:, 0, :]
        else:
            pooled = hidden

        self.dimensions = int(pooled.shape[-1])
        if dimensions is not None and 32 <= dimensions < pooled.shape[-1]:
            pooled = pooled[:, :dimensions]
        normalized = _l2_normalize(pooled.astype(np.float32))
        return [row.tolist() for row in normalized]


class RerankRuntime:
    def __init__(self, model_id: str, candidates: List[str]) -> None:
        self.model_id = model_id
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        onnx_path = _download_onnx(model_id, candidates)
        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = ORT_THREADS
        self.session = ort.InferenceSession(
            onnx_path,
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_names = {inp.name for inp in self.session.get_inputs()}

    def score_pairs(self, query: str, documents: List[str]) -> List[float]:
        if not documents:
            return []
        enc = self.tokenizer(
            [query] * len(documents),
            documents,
            padding=True,
            truncation=True,
            max_length=RERANK_MAX_TOKENS,
            return_tensors="np",
        )
        feeds: Dict[str, np.ndarray] = {
            "input_ids": enc["input_ids"].astype(np.int64),
            "attention_mask": enc["attention_mask"].astype(np.int64),
        }
        if "token_type_ids" in self.input_names and "token_type_ids" in enc:
            feeds["token_type_ids"] = enc["token_type_ids"].astype(np.int64)

        logits = self.session.run(None, feeds)[0]
        if logits.ndim == 2 and logits.shape[1] == 1:
            raw = logits[:, 0]
        elif logits.ndim == 2 and logits.shape[1] >= 2:
            raw = logits[:, 1] - logits[:, 0]
        else:
            raw = logits.reshape(-1)
        probs = _sigmoid(raw.astype(np.float32))
        return [float(s) for s in probs]


app = FastAPI(title="Glassgate Memory Inference Sidecar", version="0.1.0")
_embed_runtime: Optional[EmbeddingRuntime] = None
_rerank_runtime: Optional[RerankRuntime] = None


@app.on_event("startup")
def _startup() -> None:
    global _embed_runtime, _rerank_runtime
    if not LAZY_LOAD:
        if EMBEDDING_MODEL_ID and EMBEDDING_MODEL_ID.lower() != "disabled":
            _embed_runtime = EmbeddingRuntime(EMBEDDING_MODEL_ID, EMBEDDING_ONNX_CANDIDATES)
        if RERANK_MODEL_ID and RERANK_MODEL_ID.lower() != "disabled":
            _rerank_runtime = RerankRuntime(RERANK_MODEL_ID, RERANK_ONNX_CANDIDATES)


class EmbeddingsRequest(BaseModel):
    model: Optional[str] = None
    input: Union[str, List[str]]
    dimensions: Optional[int] = Field(default=None, ge=32, le=4096)


class RerankRequest(BaseModel):
    model: Optional[str] = None
    query: str = Field(..., min_length=1, max_length=4_000)
    documents: List[str] = Field(..., min_length=1, max_length=64)
    top_n: Optional[int] = Field(default=None, ge=1, le=64)


@app.get("/healthz")
def healthz() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "glassgate-memory-inference",
        "embedding_model": EMBEDDING_MODEL_ID,
        "embedding_loaded": _embed_runtime is not None,
        "embedding_dimensions": _embed_runtime.dimensions if _embed_runtime is not None else 768,
        "rerank_model": RERANK_MODEL_ID,
        "rerank_loaded": _rerank_runtime is not None,
    }


@app.post("/v1/embeddings")
def create_embeddings(req: EmbeddingsRequest) -> Dict[str, Any]:
    global _embed_runtime
    if not EMBEDDING_MODEL_ID or EMBEDDING_MODEL_ID.lower() == "disabled":
        raise HTTPException(status_code=503, detail="Local embedding model is disabled")
    texts = [req.input] if isinstance(req.input, str) else req.input
    if len(texts) == 0 or len(texts) > 64:
        raise HTTPException(status_code=400, detail="input must contain between 1 and 64 strings")
    cleaned = [t[:16_000] for t in texts]
    t0 = time.perf_counter()
    if _embed_runtime is None:
        _embed_runtime = EmbeddingRuntime(EMBEDDING_MODEL_ID, EMBEDDING_ONNX_CANDIDATES)
    vectors = _embed_runtime.embed(cleaned, dimensions=req.dimensions)
    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "object": "list",
        "model": EMBEDDING_MODEL_ID,
        "data": [
            {"object": "embedding", "index": idx, "embedding": vec}
            for idx, vec in enumerate(vectors)
        ],
        "usage": {
            "prompt_tokens": sum(max(1, len(t) // 4) for t in cleaned),
            "total_tokens": sum(max(1, len(t) // 4) for t in cleaned),
            "latency_ms": latency_ms,
        },
    }


@app.post("/v1/rerank")
def rerank_documents(req: RerankRequest) -> Dict[str, Any]:
    global _rerank_runtime
    if not RERANK_MODEL_ID or RERANK_MODEL_ID.lower() == "disabled":
        raise HTTPException(status_code=503, detail="Local rerank model is disabled")
    t0 = time.perf_counter()
    if _rerank_runtime is None:
        _rerank_runtime = RerankRuntime(RERANK_MODEL_ID, RERANK_ONNX_CANDIDATES)
    docs = [d[:8_000] for d in req.documents]
    scores = _rerank_runtime.score_pairs(req.query, docs)
    ranked = sorted(
        [{"index": idx, "relevance_score": round(score, 6)} for idx, score in enumerate(scores)],
        key=lambda item: item["relevance_score"],
        reverse=True,
    )
    if req.top_n is not None:
        ranked = ranked[: req.top_n]
    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    return {
        "model": RERANK_MODEL_ID,
        "results": ranked,
        "latency_ms": latency_ms,
    }
