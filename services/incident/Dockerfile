# Multi-stage build keeps the runtime image small and free of build tooling.
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY libs/sentinel_core /app/libs/sentinel_core
COPY services/incident /app/services/incident

RUN pip install --no-cache-dir /app/libs/sentinel_core \
 && pip install --no-cache-dir /app/services/incident

EXPOSE 8005

RUN useradd --create-home --uid 10001 sentinel
USER sentinel

# Apply migrations on start, then serve. `alembic upgrade head` is idempotent.
CMD ["sh", "-c", "cd /app/services/incident && alembic upgrade head && uvicorn incident.main:app --host 0.0.0.0 --port 8005"]
