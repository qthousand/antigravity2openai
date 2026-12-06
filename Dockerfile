FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGY_DATA_DIR=/app/data \
    AGY_BIN=/opt/agy-bin/agy \
    PORT=18331

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY agy_installer.py account_pool.py bridge.py openai_function_mcp_v2.py webui.html ./

RUN mkdir -p /opt/agy-bin /app/data \
    && python -c "from pathlib import Path; from agy_installer import ensure_agy_installed; ensure_agy_installed(Path('/opt/agy-bin'))"

EXPOSE 18331
VOLUME ["/app/data"]

CMD ["python", "bridge.py"]
