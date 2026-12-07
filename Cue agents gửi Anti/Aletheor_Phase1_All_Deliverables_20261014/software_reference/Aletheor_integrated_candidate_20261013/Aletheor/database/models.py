from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field

Verdict = Literal["SAFE", "SUSPICIOUS", "DANGER", "INSUFFICIENT_DATA"]

class RedFlag(BaseModel):
    severity: Literal["critical", "high", "medium", "low"]
    title: str
    detail: str
    category: str

class RadarMetrics(BaseModel):
    domain_age: int | None = Field(default=None, ge=0, le=100)
    infrastructure: int | None = Field(default=None, ge=0, le=100)
    code_behavior: int | None = Field(default=None, ge=0, le=100)
    social_engineering: int | None = Field(default=None, ge=0, le=100)
    community_trust: int | None = Field(default=None, ge=0, le=100)

class InspectionResult(BaseModel):
    inspection_id: int | None = None
    kind: str
    verdict: Verdict
    trust_score: int | None = Field(default=None, ge=0, le=100)
    radar_metrics: RadarMetrics
    summary: str
    red_flags: list[RedFlag] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class URLRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)

class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=20000)
    gemini_opt_in: bool = False
