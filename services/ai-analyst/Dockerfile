# Multi-stage build keeps the runtime image small and free of build tooling.
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY libs/sentinel_core /app/libs/sentinel_core
COPY services/ai-analyst /app/services/ai-analyst

RUN pip install --no-cache-dir /app/libs/sentinel_core \
 && pip install --no-cache-dir /app/services/ai-analyst

EXPOSE 8007

RUN useradd --create-home --uid 10001 sentinel
USER sentinel

CMD ["uvicorn", "ai_analyst.main:app", "--host", "0.0.0.0", "--port", "8007"]
