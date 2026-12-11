FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HUNTER350_WORKER_INTERVAL_SECONDS=3600 \
    HUNTER350_RESEARCH_STATE=/data/research.json

WORKDIR /app

# Hunter350 currently uses only the Python standard library.
COPY hunter350/ ./hunter350/

# A persistent Northflank volume should be mounted at /data.
RUN mkdir -p /data && chmod 0777 /data

# No inbound port is required: this is a background worker, not a website.
CMD ["python", "-m", "hunter350", "--worker"]
