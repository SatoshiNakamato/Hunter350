FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HUNTER350_WORKER_INTERVAL_SECONDS=1 \
    HUNTER350_SMTP_PROBE=true \
    HUNTER350_RESEARCH_STATE=/data/research.json \
    HUNTER350_BROWSER_ENABLED=true \
    HUNTER350_BROWSER_MAX_PAGES=2 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

COPY requirements.txt ./
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates bind9-dnsutils openssl gosu \
    && pip install --no-cache-dir -r requirements.txt \
    && python -m playwright install-deps chromium \
    && python -m playwright install --only-shell chromium \
    && groupadd --system --gid 10001 hunter350 \
    && useradd --system --uid 10001 --gid hunter350 --no-create-home hunter350 \
    && mkdir -p /data \
    && chown -R 10001:10001 /ms-playwright \
    && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*

COPY hunter350/ ./hunter350/

# A persistent Northflank volume should be mounted at /data.
COPY docker-entrypoint.sh /usr/local/bin/hunter350-entrypoint
RUN chmod 0755 /usr/local/bin/hunter350-entrypoint

# The entrypoint fixes persistent-volume ownership, then drops all worker/browser
# processes to an unprivileged UID before starting the autonomous worker.
HEALTHCHECK --interval=60s --timeout=10s --start-period=120s --retries=3 CMD ["python", "-m", "hunter350", "--health"]

ENTRYPOINT ["/usr/local/bin/hunter350-entrypoint"]
CMD ["python", "-m", "hunter350", "--worker"]
