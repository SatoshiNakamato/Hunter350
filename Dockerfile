FROM python:3.12-slim

ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/data \
    NUCLEI_TEMPLATES_DIR=/data/nuclei-templates \
    HUNTER350_WORKER_INTERVAL_SECONDS=1 \
    HUNTER350_SMTP_PROBE=true \
    HUNTER350_RESEARCH_STATE=/data/research.json \
    HUNTER350_BROWSER_ENABLED=true \
    HUNTER350_BROWSER_MAX_PAGES=2 \
    HUNTER350_NUCLEI_ENABLED=true \
    HUNTER350_NUCLEI_RATE_LIMIT=5 \
    HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE=100 \
    HUNTER350_NUCLEI_CONCURRENCY=1 \
    HUNTER350_NUCLEI_BULK_SIZE=1 \
    HUNTER350_NUCLEI_RETRIES=1 \
    HUNTER350_NUCLEI_REQUEST_TIMEOUT=8 \
    HUNTER350_NUCLEI_CONCURRENCY=10 \
    HUNTER350_NUCLEI_BULK_SIZE=10 \
    HUNTER350_NUCLEI_PROCESS_TIMEOUT=1800 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

COPY requirements.txt ./
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates bind9-dnsutils openssl gosu curl unzip \
    && NUCLEI_ARCH="$(case "${TARGETARCH:-amd64}" in arm64) echo arm64 ;; *) echo amd64 ;; esac)" \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}.zip" -o /tmp/nuclei.zip \
    && unzip -p /tmp/nuclei.zip nuclei > /usr/local/bin/nuclei \
    && chmod 0755 /usr/local/bin/nuclei \
    && nuclei -version 2>&1 | grep -q "v${NUCLEI_VERSION}" \
    && nuclei -h 2>&1 | grep -q -- "-include-templates" \
    && nuclei -h 2>&1 | grep -q -- "-validate" \
    && nuclei -h 2>&1 | grep -q -- "-resume" \
    && nuclei -h 2>&1 | grep -q -- "-include-tags" \
    && nuclei -h 2>&1 | grep -q -- "-fuzz-aggression" \
    && nuclei -h 2>&1 | grep -q -- "-rate-limit-duration" \
    && rm -f /tmp/nuclei.zip \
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
