FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

RUN groupadd --system --gid 10001 hunter350 \
    && useradd --system --uid 10001 --gid hunter350 --no-create-home hunter350

COPY hunter350/__init__.py ./hunter350/__init__.py
COPY hunter350/class_proof_contracts.py ./hunter350/class_proof_contracts.py
COPY fixture_service/ ./fixture_service/

USER 10001:10001

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD ["python", "-c", "import os,urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\",\"8080\")}/healthz', timeout=3).read()"]
CMD ["python", "-m", "fixture_service.server"]
