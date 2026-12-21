# syntax=docker/dockerfile:1.7

FROM golang:1.27.4-bookworm AS upstream-tools
ENV CGO_ENABLED=1 GOBIN=/out
RUN --mount=type=cache,target=/go/pkg/mod,sharing=locked \
    --mount=type=cache,target=/root/.cache/go-build,sharing=locked \
    mkdir -p /out /licenses \
    && go install -trimpath -ldflags='-s -w' github.com/projectdiscovery/katana/cmd/katana@v1.9.0 \
    && go install -trimpath -ldflags='-s -w' github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
    && go install -trimpath -ldflags='-s -w' github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1 \
    && go install -trimpath -ldflags='-s -w' github.com/projectdiscovery/tlsx/cmd/tlsx@v1.4.0 \
    && go install -trimpath -ldflags='-s -w' github.com/owasp-amass/amass/v5/cmd/amass@v5.1.1 \
    && cp /go/pkg/mod/github.com/projectdiscovery/katana@v1.9.0/LICENSE.md /licenses/KATANA-MIT.txt \
    && cp /go/pkg/mod/github.com/projectdiscovery/subfinder/v2@v2.17.0/LICENSE.md /licenses/SUBFINDER-MIT.txt \
    && cp /go/pkg/mod/github.com/projectdiscovery/httpx@v1.13.1/LICENSE.md /licenses/HTTPX-MIT.txt \
    && cp /go/pkg/mod/github.com/projectdiscovery/tlsx@v1.4.0/LICENSE /licenses/TLSX-MIT.txt \
    && cp /go/pkg/mod/github.com/owasp-amass/amass/v5@v5.1.1/LICENSE /licenses/AMASS-APACHE-2.0.txt

FROM python:3.12-slim

ARG TARGETARCH
ARG NUCLEI_VERSION=3.11.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    HUNTER350_TIPS_DIR=/data/hunter350-tips \
    PYTHONUNBUFFERED=1 \
    HOME=/data \
    XDG_CONFIG_HOME=/data/.config \
    XDG_CACHE_HOME=/data/.cache \
    NUCLEI_TEMPLATES_DIR=/data/nuclei-templates \
    HUNTER350_WORKER_INTERVAL_SECONDS=60 \
    HUNTER350_SMTP_PROBE=true \
    HUNTER350_RESEARCH_STATE=/data/research.json \
    HUNTER350_CUSTOM_PAYLOADS_PATH=/data/custom_payloads.json \
    HUNTER350_BROWSER_ENABLED=true \
    HUNTER350_BROWSER_MAX_PAGES=10 \
    HUNTER350_NUCLEI_ENABLED=true \
    HUNTER350_UPSTREAM_TOOLS_ENABLED=true \
    HUNTER350_AMASS_ENABLED=false \
    HUNTER350_NUCLEI_RATE_LIMIT=10 \
    HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE=250 \
    HUNTER350_NUCLEI_CONCURRENCY=1 \
    HUNTER350_NUCLEI_BULK_SIZE=1 \
    HUNTER350_NUCLEI_TEMPLATE_BUCKETS=32 \
    HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=500 \
    HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=32 \
    HUNTER350_RESOURCE_GUARD_CPU_CEILING=0.20 \
    HUNTER350_NUCLEI_RETRIES=1 \
    HUNTER350_NUCLEI_REQUEST_TIMEOUT=8 \
    HUNTER350_NUCLEI_PROCESS_TIMEOUT=1800 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

COPY --from=upstream-tools /out/katana /usr/local/bin/katana
COPY --from=upstream-tools /out/subfinder /usr/local/bin/subfinder
COPY --from=upstream-tools /out/httpx /usr/local/bin/httpx
COPY --from=upstream-tools /out/tlsx /usr/local/bin/tlsx
COPY --from=upstream-tools /out/amass /usr/local/bin/amass
COPY --from=upstream-tools /licenses/ /usr/share/licenses/hunter350-upstream/

# Keep OS package metadata and archives in BuildKit caches across builds.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates bind9-dnsutils openssl gosu curl unzip \
    && NUCLEI_ARCH="$(case "${TARGETARCH:-amd64}" in arm64) echo arm64 ;; arm) echo arm ;; 386) echo 386 ;; *) echo amd64 ;; esac)" \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt" -o /tmp/nuclei_checksums.txt \
    && curl -fsSL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}.zip" -o /tmp/nuclei.zip \
    && CHECKSUM_LINE="$(grep -E "^[0-9a-fA-F]{64}[[:space:]]+nuclei_${NUCLEI_VERSION}_linux_${NUCLEI_ARCH}\\.zip$" /tmp/nuclei_checksums.txt)" \
    && test -n "$CHECKSUM_LINE" \
    && CHECKSUM="$(printf '%s\n' "$CHECKSUM_LINE" | awk '{print $1}')" \
    && printf '%s  /tmp/nuclei.zip\n' "$CHECKSUM" | sha256sum -c - \
    && unzip -p /tmp/nuclei.zip nuclei > /usr/local/bin/nuclei \
    && chmod 0755 /usr/local/bin/nuclei \
    && nuclei -version 2>&1 | grep -q "v${NUCLEI_VERSION}" \
    && nuclei -h 2>&1 | grep -q -- "-include-templates" \
    && nuclei -h 2>&1 | grep -q -- "-validate" \
    && nuclei -h 2>&1 | grep -q -- "-resume" \
    && nuclei -h 2>&1 | grep -q -- "-include-tags" \
    && nuclei -h 2>&1 | grep -q -- "-fuzz-aggression" \
    && nuclei -h 2>&1 | grep -q -- "-rate-limit-duration" \
    && nuclei -h 2>&1 | grep -q -- "-update-template-dir" \
    && rm -f /tmp/nuclei.zip /tmp/nuclei_checksums.txt

# Dependency changes invalidate only this layer; BuildKit reuses pip downloads.
COPY requirements.txt ./
RUN --mount=type=cache,target=/root/.cache/pip,sharing=locked \
    pip install -r requirements.txt

# Chromium OS libraries and browser shell are kept in a separate layer so
# Python application-code changes never trigger browser reinstallation.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update \
    && python -m playwright install-deps chromium \
    && python -m playwright install --only-shell chromium \
    && groupadd --system --gid 10001 hunter350 \
    && useradd --system --uid 10001 --gid hunter350 --no-create-home hunter350 \
    && mkdir -p /data \
    && chown -R 10001:10001 /ms-playwright \
    && chmod -R a+rX /ms-playwright
COPY hunter350/ ./hunter350/
COPY resources/ ./resources/
# Public program seeds are runtime configuration and must be present in the image.
COPY config/ ./config/
RUN test -s /app/config/hackerone_program_urls.txt

# A persistent Northflank volume should be mounted at /data.
COPY docker-entrypoint.sh /usr/local/bin/hunter350-entrypoint
RUN chmod 0755 /usr/local/bin/hunter350-entrypoint

# The entrypoint fixes persistent-volume ownership, then drops all worker/browser
# processes to an unprivileged UID before starting the autonomous worker.
HEALTHCHECK --interval=60s --timeout=10s --start-period=120s --retries=3 CMD ["python", "-m", "hunter350", "--health"]

ENTRYPOINT ["/usr/local/bin/hunter350-entrypoint"]
CMD ["python", "-m", "hunter350", "--worker"]
