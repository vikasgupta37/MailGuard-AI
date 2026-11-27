from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator

Verdict = Literal["phishing", "suspicious", "benign", "spam", "inconclusive"]
Status = Literal["pending_review", "approved", "rejected", "mock_sent", "failed"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Indicator(Strict):
    indicator_id: str
    category: str
    description: str
    evidence_id: str
    weight: int = Field(ge=0)
    reason: str


class Confidence(Strict):
    level: Literal["low", "medium", "high"]
    score: None = None
    method: Literal["documented_heuristic"] = "documented_heuristic"


class Assessment(Strict):
    analysis_id: str
    created_at: str
    mode: str
    verdict: Verdict
    confidence: Confidence
    threat_score: int
    rubric_version: str
    summary: dict
    evidence: dict[str, str]
    indicators: list[Indicator]
    missing_evidence: list[str]
    assumptions: list[str]
    knowledge_sources: dict[str, dict]
    recommended_actions: list[str]
    user_notice: str
    soc_note: str
    revision: int = 1
    approval_status: Status = "pending_review"
    tool_calls: int = 0

    @model_validator(mode="after")
    def references(self):
        ids = [i.indicator_id for i in self.indicators]
        if len(set(ids)) != len(ids) or any(
            i.evidence_id not in self.evidence for i in self.indicators
        ):
            raise ValueError("Invalid indicator references")
        if self.threat_score != sum(i.weight for i in self.indicators):
            raise ValueError("Invalid threat score")
        return self
