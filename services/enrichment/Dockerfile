# Multi-stage build keeps the runtime image small and free of build tooling.
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY libs/sentinel_core /app/libs/sentinel_core
COPY services/enrichment /app/services/enrichment

RUN pip install --no-cache-dir /app/libs/sentinel_core \
 && pip install --no-cache-dir /app/services/enrichment

EXPOSE 8003

# Mount a GeoLite2-Country.mmdb at /data to enable geo enrichment (optional).
VOLUME ["/data"]

RUN useradd --create-home --uid 10001 sentinel
USER sentinel

CMD ["uvicorn", "enrichment.main:app", "--host", "0.0.0.0", "--port", "8003"]
