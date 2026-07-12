"""The structured analyst report — the ONLY shape the LLM is allowed to produce.

Forcing the model's output through this Pydantic model is the guardrail: a
hallucinated or malformed response fails validation and triggers the templated
fallback, so downstream consumers (the dashboard, reports) always get a
well-typed object, never raw model text.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class AnalystReport(BaseModel):
    summary: str = Field(..., description="2-4 sentence plain-English incident summary")
    likely_attack_path: list[str] = Field(
        default_factory=list,
        description="Ordered ATT&CK steps, e.g. 'Initial Access (T1190)'",
    )
    recommended_actions: list[str] = Field(
        default_factory=list, description="Concrete, prioritized response steps"
    )
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    #: True when produced by the deterministic fallback rather than the LLM, so
    #: the UI can badge it honestly.
    generated_by_fallback: bool = False
