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

# The release builder must pass these from its immutable source/build metadata.
# GitHub Actions passes the HUNTER350_BUILD_* args explicitly. Northflank's
# Git-triggered BuildKit build passes no custom args, but it injects
# NF_GIT_SHA and NF_GIT_BRANCH as build args (and a build id/name when
# available), so the effective HUNTER350_* values fall back to those platform
# values. Northflank documents no repository build arg; this Dockerfile
# belongs to SatoshiNakamato/Hunter350 (see the OCI source label below), and
# an explicit HUNTER350_BUILD_REPOSITORY arg still overrides that default.
# When no platform build identifier is supplied, the full commit SHA is used
# as the build identifier (a valid Northflank image tag form); empty or
# literal "unknown" provenance is rejected below instead of being recorded.
ARG NF_GIT_SHA=
ARG NF_GIT_BRANCH=
ARG NF_BUILD_ID=
ARG NORTHFLANK_BUILD_ID=
ARG HUNTER350_BUILD_REPOSITORY=SatoshiNakamato/Hunter350
ARG HUNTER350_BUILD_BRANCH=${NF_GIT_BRANCH}
ARG HUNTER350_BUILD_REVISION=${NF_GIT_SHA}
ARG HUNTER350_BUILD_ID=${NF_BUILD_ID}
ARG HUNTER350_BUILD_ID=${HUNTER350_BUILD_ID:-$NORTHFLANK_BUILD_ID}
ARG HUNTER350_BUILD_ID=${HUNTER350_BUILD_ID:-$HUNTER350_BUILD_REVISION}
# Refuse to publish an image that cannot be traced to its source/build. Runtime
# still reports unknown values defensively for platforms that bypass this build.
RUN case "$HUNTER350_BUILD_REPOSITORY" in ""|unknown) echo "ERROR: missing or unknown HUNTER350_BUILD_REPOSITORY provenance" >&2; exit 1;; esac \
    && case "$HUNTER350_BUILD_BRANCH" in ""|unknown) echo "ERROR: missing or unknown HUNTER350_BUILD_BRANCH provenance" >&2; exit 1;; esac \
    && case "$HUNTER350_BUILD_REVISION" in ""|unknown) echo "ERROR: missing or unknown HUNTER350_BUILD_REVISION provenance" >&2; exit 1;; esac \
    && case "$HUNTER350_BUILD_ID" in ""|unknown) echo "ERROR: missing or unknown HUNTER350_BUILD_ID provenance" >&2; exit 1;; esac \
    && printf '%s' "$HUNTER350_BUILD_REPOSITORY" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' \
    && printf '%s' "$HUNTER350_BUILD_BRANCH" | grep -Eq '^[A-Za-z0-9_./-]{1,160}$' \
    && printf '%s' "$HUNTER350_BUILD_REVISION" | grep -Eq '^[0-9a-fA-F]{40}$' \
    && printf '%s' "$HUNTER350_BUILD_ID" | grep -Eq '^[A-Za-z0-9_.:/-]{1,160}$' \
    && mkdir -p /usr/share/hunter350 \
    && printf '{"repository":"%s","branch":"%s","revision":"%s","build_id":"%s"}\n' \
        "$HUNTER350_BUILD_REPOSITORY" "$HUNTER350_BUILD_BRANCH" \
        "$HUNTER350_BUILD_REVISION" "$HUNTER350_BUILD_ID" \
        > /usr/share/hunter350/build-provenance.json \
    && chmod 0444 /usr/share/hunter350/build-provenance.json
LABEL org.opencontainers.image.source="https://github.com/SatoshiNakamato/Hunter350" \
      org.opencontainers.image.revision="${HUNTER350_BUILD_REVISION}" \
      io.hunter350.build.repository="${HUNTER350_BUILD_REPOSITORY}" \
      org.opencontainers.image.ref.name="${HUNTER350_BUILD_BRANCH}" \
      io.hunter350.build.id="${HUNTER350_BUILD_ID}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    MALLOC_ARENA_MAX=2 \
    HUNTER350_TIPS_DIR=/data/hunter350-tips \
    PYTHONUNBUFFERED=1 \
    HOME=/data \
    XDG_CONFIG_HOME=/data/.config \
    XDG_CACHE_HOME=/data/.cache \
    HUNTER350_WORKER_INTERVAL_SECONDS=60 \
    HUNTER350_SMTP_PROBE=true \
    HUNTER350_RESEARCH_STATE=/data/research.json \
    HUNTER350_STATE_SYNC_REQUIRED=true \
    HUNTER350_CUSTOM_PAYLOADS_PATH=/data/custom_payloads.json \
    HUNTER350_BROWSER_ENABLED=true \
    HUNTER350_BROWSER_MAX_PAGES=1 \
    HUNTER350_BROWSER_TEMP_MAX_MB=96 \
    HUNTER350_NUCLEI_ENABLED=true \
    HUNTER350_UPSTREAM_TOOLS_ENABLED=true \
    HUNTER350_AMASS_ENABLED=false \
    HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB=260 \
    HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB=192 \
    HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB=160 \
    HUNTER350_RESOURCE_GUARD_CPU_CEILING=0 \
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
    && apt-get install -y --no-install-recommends ca-certificates bind9-dnsutils openssl gosu curl unzip findutils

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
COPY programs/ ./programs/
# Local program templates are runtime configuration and must be present in the image.
COPY config/ ./config/
RUN test -s /app/programs/template/program.json

# A persistent Northflank volume should be mounted at /data.
COPY docker-entrypoint.sh /usr/local/bin/hunter350-entrypoint
COPY docker-healthcheck.sh /usr/local/bin/hunter350-healthcheck
RUN chmod 0755 /usr/local/bin/hunter350-entrypoint /usr/local/bin/hunter350-healthcheck

# The entrypoint fixes persistent-volume ownership, then drops all worker/browser
# processes to an unprivileged UID before starting the autonomous worker.
HEALTHCHECK --interval=60s --timeout=5s --start-period=120s --retries=3 CMD ["/usr/local/bin/hunter350-healthcheck"]

ENTRYPOINT ["/usr/local/bin/hunter350-entrypoint"]
CMD ["python", "-m", "hunter350", "--worker"]