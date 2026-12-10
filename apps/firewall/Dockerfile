FROM python:3.12-slim

WORKDIR /app

RUN useradd --create-home --shell /bin/bash firewall
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py telemetry.py .
RUN mkdir -p /home/firewall/.cache/huggingface && chown -R firewall:firewall /app /home/firewall/.cache
USER firewall

ENV PORT=8090
ENV GLASSGATE_INJECTION_MODEL=Horizon-Labs/prompt-injection-guard-small
ENV GLASSGATE_ONNX_FILE=onnx/model_quantized.onnx
ENV HF_HOME=/home/firewall/.cache/huggingface

# Pre-cache default Apache-2.0 ONNX weights & tokenizer so runtime works on internal_mesh with zero internet egress
RUN python3 -c "from huggingface_hub import hf_hub_download; from transformers import AutoTokenizer; AutoTokenizer.from_pretrained('Horizon-Labs/prompt-injection-guard-small'); hf_hub_download('Horizon-Labs/prompt-injection-guard-small', 'onnx/model_quantized.onnx')"

EXPOSE 8090
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8090"]
