# Multi-stage build keeps the runtime image small and free of build tooling.
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# Install the shared core library first (better layer caching), then the service.
COPY libs/sentinel_core /app/libs/sentinel_core
COPY services/normalization /app/services/normalization

RUN pip install --no-cache-dir /app/libs/sentinel_core \
 && pip install --no-cache-dir /app/services/normalization

EXPOSE 8001

# A non-root user is table stakes for a security product.
RUN useradd --create-home --uid 10001 sentinel
USER sentinel

CMD ["uvicorn", "normalization.main:app", "--host", "0.0.0.0", "--port", "8001"]
