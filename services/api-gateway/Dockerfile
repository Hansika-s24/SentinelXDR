# Multi-stage build keeps the runtime image small and free of build tooling.
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY libs/sentinel_core /app/libs/sentinel_core
COPY services/api-gateway /app/services/api-gateway

RUN pip install --no-cache-dir /app/libs/sentinel_core \
 && pip install --no-cache-dir /app/services/api-gateway

EXPOSE 8000

RUN useradd --create-home --uid 10001 sentinel
USER sentinel

CMD ["uvicorn", "gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
