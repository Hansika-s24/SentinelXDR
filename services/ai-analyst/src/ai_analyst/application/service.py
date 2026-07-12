"""Analyst use case: incident -> validated AnalystReport.

Flow: build the strict prompt, ask the LLM, parse+validate the JSON into
:class:`AnalystReport`. ANY failure — model down, timeout, invalid JSON, schema
mismatch, or AI disabled — resolves to the deterministic templated report. The
caller always gets a valid report; the ``generated_by_fallback`` flag tells the
truth about how it was produced.
"""

from __future__ import annotations

import json
import logging

from pydantic import ValidationError
from sentinel_core.schema import Incident

from ..domain.fallback import templated_report
from ..domain.prompt import build_prompt
from ..domain.report import AnalystReport
from ..infrastructure.llm import LLMClient, LLMUnavailable

logger = logging.getLogger(__name__)


class AnalystService:
    def __init__(self, llm: LLMClient, *, enabled: bool = True) -> None:
        self._llm = llm
        self._enabled = enabled

    async def analyze(self, incident: Incident) -> AnalystReport:
        if not self._enabled:
            return templated_report(incident)

        prompt = build_prompt(incident)
        try:
            raw = await self._llm.generate(prompt)
            report = _parse(raw)
        except (LLMUnavailable, ValidationError, ValueError) as exc:
            logger.warning("LLM analysis failed (%s); using templated fallback", exc)
            return templated_report(incident)

        # Never trust the model's confidence blindly at the extremes.
        report.confidence = max(0.0, min(report.confidence, 1.0))
        return report


def _parse(raw: str) -> AnalystReport:
    """Parse the model's JSON into a validated report. Tolerates the model
    wrapping JSON in prose by extracting the first {...} block."""
    text = raw.strip()
    if not text:
        raise ValueError("empty LLM response")
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("no JSON object in LLM response")
    data = json.loads(text[start : end + 1])
    return AnalystReport.model_validate(data)
