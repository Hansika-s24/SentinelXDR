# AI-Analyst Service

Turns an incident into a structured, human-readable analyst report using a local
LLM (Ollama + Llama 3) — with a **deterministic fallback** so it always works,
even with no model available.

## Contract

`POST /api/v1/analyze` (an `Incident`) → `AnalystReport`:

```json
{
  "summary": "…",
  "likely_attack_path": ["Command and Control (T1071)"],
  "recommended_actions": ["Block the IP", "Isolate web01"],
  "confidence": 0.8,
  "generated_by_fallback": false
}
```

## Why it's safe to depend on

The model output is forced through a Pydantic schema. If the LLM is **down**,
**times out**, returns **invalid JSON**, or fails **validation** — or if AI is
disabled — the service returns a `templated_report` built deterministically from
the incident's own signals/MITRE/observables, flagged `generated_by_fallback:
true`. The caller always gets a valid, typed report.

- `domain/prompt.py` — strict, grounded prompt (JSON-only, no invention).
- `domain/report.py` — the schema (the guardrail).
- `domain/fallback.py` — the deterministic templated report.
- `infrastructure/llm.py` — `LLMClient` Protocol → Ollama or a test double.

## Configuration (env, `SENTINEL_` prefix)

`SENTINEL_OLLAMA_URL` (default `http://ollama:11434`), `SENTINEL_OLLAMA_MODEL`
(default `llama3`), `SENTINEL_OLLAMA_TIMEOUT_SECONDS`, `SENTINEL_AI_ENABLED`.

## Running the model (optional)

```bash
# on your host or a container:
ollama pull llama3
ollama serve            # exposes :11434
```

Without Ollama, every report is the templated fallback — fine for CI and demos.

## Validate

```bash
pip install -e libs/sentinel_core -e "services/ai-analyst[dev]"
cd services/ai-analyst && pytest -q      # offline, LLM mocked
ruff check src tests
```
