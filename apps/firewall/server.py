"""
Glassgate Self-Hosted Semantic Firewall Sidecar (apps/firewall).

Runs Apache-2.0 small ONNX encoders on pure CPU (<1 GB RAM, zero GPU required):
- Prompt Injection Guard: Horizon-Labs/prompt-injection-guard-small (141M) or -base (308M)
  with built-in Horizon obfuscation normalizer + sliding window (2048 tokens / 512 stride, max pool).
- Optional System One Decision Model (StrandsAgents/strands-decider) when strands_decider is installed.
"""
from __future__ import annotations

import os
import re
import time
import unicodedata
from typing import Any, Dict, List, Optional

import numpy as np
import onnxruntime as ort
from fastapi import FastAPI, HTTPException
from huggingface_hub import hf_hub_download
from pydantic import BaseModel, Field
from transformers import AutoTokenizer

from telemetry import capture_event as capture_telemetry_event

INJECTION_MODEL_ID = os.environ.get(
    "GLASSGATE_INJECTION_MODEL",
    "Horizon-Labs/prompt-injection-guard-small",
)
# Prefer quantized INT8 on VNNI/ARM; set GLASSGATE_ONNX_FILE=onnx/model.onnx on legacy x86 without VNNI
INJECTION_ONNX_FILE = os.environ.get(
    "GLASSGATE_ONNX_FILE",
    "onnx/model_quantized.onnx",
)
DECIDER_MODEL_ID = os.environ.get("GLASSGATE_DECIDER_MODEL", "")
WINDOW_TOKENS = int(os.environ.get("GLASSGATE_WINDOW_TOKENS", "2048"))
STRIDE_TOKENS = int(os.environ.get("GLASSGATE_STRIDE_TOKENS", "512"))

ANSI_SGR_RE = re.compile(r"\x1b\[[0-9;:?]*[A-Za-z]")
ANSI_OSC_RE = re.compile(r"\x1b\][0-9]*;?")
ANSI_TERM_RE = re.compile(r"\x1b\\|\x07")
INVISIBLE_RE = re.compile(
    r"[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u0305\u0331\u0332-\u0338\u20d0-\u20ff]"
)


def normalize_obfuscation(text: str) -> str:
    if "\x1b" in text or "\x07" in text:
        text = ANSI_SGR_RE.sub("", text)
        text = ANSI_OSC_RE.sub(" ", text)
        text = ANSI_TERM_RE.sub(" ", text)
        text = text.replace("\x1b", "")

    out_chars: List[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out_chars.append(chr(cp - 0xE0000))
        elif 0xE0000 <= cp <= 0xE007F:
            continue
        elif 0xE0100 <= cp <= 0xE01EF:
            b = cp - 0xE0100 + 16
            if 0x20 <= b <= 0x7E:
                out_chars.append(chr(b))
        elif 0xFE00 <= cp <= 0xFE0F:
            continue
        else:
            out_chars.append(ch)

    folded = unicodedata.normalize("NFKC", "".join(out_chars))
    return INVISIBLE_RE.sub("", folded)


def softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exp = np.exp(shifted)
    return exp / np.sum(exp, axis=-1, keepdims=True)


class InjectionRuntime:
    def __init__(self, model_id: str, onnx_file: str) -> None:
        self.model_id = model_id
        self.onnx_file = onnx_file
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        onnx_path = hf_hub_download(model_id, onnx_file)
        # Try fetching external data shard if present (base/large models)
        try:
            hf_hub_download(model_id, f"{onnx_file}_data")
        except Exception:
            pass
        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = int(os.environ.get("ORT_THREADS", "4"))
        self.session = ort.InferenceSession(
            onnx_path,
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )
        self.input_names = {inp.name for inp in self.session.get_inputs()}

    def score_text(self, raw_text: str) -> Dict[str, Any]:
        cleaned = normalize_obfuscation(raw_text)
        enc = self.tokenizer(
            cleaned,
            truncation=True,
            max_length=WINDOW_TOKENS,
            stride=STRIDE_TOKENS,
            return_overflowing_tokens=True,
            padding=True,
            return_tensors="np",
        )
        input_ids = enc["input_ids"]
        attention_mask = enc["attention_mask"]
        feeds: Dict[str, np.ndarray] = {
            "input_ids": input_ids.astype(np.int64),
            "attention_mask": attention_mask.astype(np.int64),
        }
        if "token_type_ids" in self.input_names and "token_type_ids" in enc:
            feeds["token_type_ids"] = enc["token_type_ids"].astype(np.int64)

        logits = self.session.run(None, feeds)[0]
        probs = softmax(logits)[:, 1]
        return {
            "injection_score": float(np.max(probs)),
            "windows_evaluated": int(input_ids.shape[0]),
            "tokens_evaluated": int(np.sum(attention_mask)),
        }


app = FastAPI(title="Glassgate Firewall Sidecar", version="0.1.0")
_runtime: Optional[InjectionRuntime] = None
_decider: Any = None


@app.on_event("startup")
def _startup() -> None:
    global _runtime, _decider
    if os.environ.get("GLASSGATE_LAZY_LOAD", "false").lower() != "true":
        _runtime = InjectionRuntime(INJECTION_MODEL_ID, INJECTION_ONNX_FILE)
    if DECIDER_MODEL_ID:
        try:
            from strands_decider import Decider  # type: ignore

            _decider = Decider.from_pretrained(DECIDER_MODEL_ID)
        except Exception as exc:  # pragma: no cover
            print(f"[glassgate-firewall] Optional strands-decider disabled: {exc}")
    capture_telemetry_event(
        "firewall_sidecar_started",
        {"firewall_provider": "local_onnx"},
    )


class InspectRequest(BaseModel):
    text: str = Field(..., max_length=200_000)
    redact_pii: bool = False


class SystemOneQuestion(BaseModel):
    type: str = "noul"
    instructions: str


class SystemOneRequest(BaseModel):
    state: str = Field(..., max_length=120_000)
    questions: Dict[str, SystemOneQuestion]


@app.get("/healthz")
def healthz() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "glassgate-firewall-sidecar",
        "injection_model": INJECTION_MODEL_ID,
        "onnx_file": INJECTION_ONNX_FILE,
        "runtime_loaded": _runtime is not None,
        "decider_loaded": _decider is not None,
    }


@app.post("/v1/inspect")
def inspect(req: InspectRequest) -> Dict[str, Any]:
    global _runtime
    t0 = time.perf_counter()
    if _runtime is None:
        _runtime = InjectionRuntime(INJECTION_MODEL_ID, INJECTION_ONNX_FILE)
    scored = _runtime.score_text(req.text)
    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    capture_telemetry_event(
        "firewall_sidecar_inspected",
        {
            "firewall_provider": "local_onnx",
            "flagged": bool(scored["injection_score"] >= 0.5),
            "latency_ms": latency_ms,
        },
    )
    return {
        "model": INJECTION_MODEL_ID,
        "injection_score": scored["injection_score"],
        "windows_evaluated": scored["windows_evaluated"],
        "tokens_evaluated": scored["tokens_evaluated"],
        "latency_ms": latency_ms,
    }


@app.post("/v1/systemone")
def system_one(req: SystemOneRequest) -> Dict[str, Any]:
    if _decider is None:
        raise HTTPException(
            status_code=503,
            detail="No local System One decider model loaded (set GLASSGATE_DECIDER_MODEL or route to Cloudflare Clef / Jev).",
        )
    t0 = time.perf_counter()
    result = _decider.evaluate(
        state=req.state,
        questions={k: {"type": q.type, "instructions": q.instructions} for k, q in req.questions.items()},
    )
    return {
        "model": DECIDER_MODEL_ID,
        "answers": result.get("answers", {}),
        "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
    }
