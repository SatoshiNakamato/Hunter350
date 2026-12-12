FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

RUN groupadd --system --gid 10001 hunter350 \
    && useradd --system --uid 10001 --gid hunter350 --no-create-home hunter350

COPY --chown=10001:10001 hunter350/__init__.py ./hunter350/__init__.py
COPY --chown=10001:10001 hunter350/class_proof_contracts.py ./hunter350/class_proof_contracts.py
COPY --chown=10001:10001 fixture_service/ ./fixture_service/

USER 10001:10001

EXPOSE 8080
CMD ["python", "-m", "fixture_service.server"]
