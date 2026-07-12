# Multi-stage build. WeasyPrint needs native libs, installed here so the
# container produces real PDFs (the app falls back to HTML without them).
FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# WeasyPrint runtime dependencies.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi-dev \
    libcairo2 shared-mime-info \
 && rm -rf /var/lib/apt/lists/*

COPY libs/sentinel_core /app/libs/sentinel_core
COPY services/reporting /app/services/reporting

RUN pip install --no-cache-dir /app/libs/sentinel_core \
 && pip install --no-cache-dir "/app/services/reporting[pdf]"

EXPOSE 8008

RUN useradd --create-home --uid 10001 sentinel
USER sentinel

CMD ["uvicorn", "reporting.main:app", "--host", "0.0.0.0", "--port", "8008"]
