FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HUNTER350_WORKER_INTERVAL_SECONDS=60 \
    HUNTER350_RESEARCH_STATE=/data/research.json \
    HUNTER350_BROWSER_ENABLED=true \
    HUNTER350_BROWSER_MAX_PAGES=2

WORKDIR /app

COPY requirements.txt ./
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates bind9-dnsutils openssl \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m playwright install-deps chromium \
    && python -m playwright install --only-shell chromium \
    && rm -rf /var/lib/apt/lists/*

COPY hunter350/ ./hunter350/

# A persistent Northflank volume should be mounted at /data.
RUN mkdir -p /data && chmod 0777 /data

# The worker has a headless browser and a restricted terminal; no inbound port is needed.
CMD ["python", "-m", "hunter350", "--worker"]
