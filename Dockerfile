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
    && apt-get install -y --no-install-recommends ca-certificates bind9-dnsutils openssl gosu \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m playwright install-deps chromium \
    && python -m playwright install --only-shell chromium \
    && rm -rf /var/lib/apt/lists/*

COPY hunter350/ ./hunter350/
COPY docker-entrypoint.sh /usr/local/bin/hunter350-entrypoint

# The container starts as root only to normalize persistent-volume ownership and
# permissions, then drops permanently to the unprivileged worker account.
RUN groupadd --system --gid 10001 hunter350 \
    && useradd --system --uid 10001 --gid hunter350 --home-dir /app \
       --no-create-home --shell /usr/sbin/nologin hunter350 \
    && mkdir -p /data \
    && chown hunter350:hunter350 /data \
    && chmod 0700 /data \
    && chmod 0755 /usr/local/bin/hunter350-entrypoint

ENTRYPOINT ["/usr/local/bin/hunter350-entrypoint"]
# The worker has a headless browser and a restricted terminal; no inbound port is needed.
CMD ["python", "-m", "hunter350", "--worker"]
