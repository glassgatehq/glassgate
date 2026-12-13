FROM python:3.12-slim

WORKDIR /app

RUN useradd --create-home --shell /bin/bash inference
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py .
RUN mkdir -p /home/inference/.cache/huggingface && chown -R inference:inference /app /home/inference/.cache
USER inference

ENV PORT=8091
ENV GLASSGATE_EMBEDDING_MODEL=Snowflake/snowflake-arctic-embed-m-v2.0
ENV GLASSGATE_EMBEDDING_ONNX_FILE=onnx/model_int8.onnx
ENV GLASSGATE_RERANK_MODEL=hindsight-ai/hs-rerank-1
ENV GLASSGATE_RERANK_ONNX_FILE=onnx/model.onnx
ENV HF_HOME=/home/inference/.cache/huggingface

# Pre-cache Apache-2.0 / MIT INT8 ONNX weights & tokenizers so runtime works on internal_mesh with zero internet egress
RUN python3 -c "from huggingface_hub import hf_hub_download; from transformers import AutoTokenizer; \
  AutoTokenizer.from_pretrained('Snowflake/snowflake-arctic-embed-m-v2.0'); \
  hf_hub_download('Snowflake/snowflake-arctic-embed-m-v2.0', 'onnx/model_int8.onnx'); \
  AutoTokenizer.from_pretrained('hindsight-ai/hs-rerank-1'); \
  hf_hub_download('hindsight-ai/hs-rerank-1', 'onnx/model.onnx')"

EXPOSE 8091
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8091"]
