"""
### File: backend/schemas.py
ALETHEOR SMS CHECKER - API Contracts
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SmsCheckRequest(BaseModel):
    sender_name: str = Field(default="", description="Tên hiển thị của người/nhà gửi trên tin nhắn")
    phone_number: str = Field(default="", description="Số điện thoại người gửi nếu người dùng biết")
    message: str = Field(..., min_length=1, description="Toàn văn nội dung tin nhắn")
    consent_ai: bool = Field(default=False, description="Người dùng đồng ý gửi nội dung tới dịch vụ AI bên ngoài")


class ReasonItem(BaseModel):
    badge: str = ""
    detail: str = ""


class LinkAnalysis(BaseModel):
    raw: str = ""
    url: str = ""
    host: str = ""
    status: str = "PENDING"
    verdict: Optional[str] = None
    trust_score: Optional[int] = None
    threat_type: Optional[str] = None
    page_title: Optional[str] = None
    reasons: List[ReasonItem] = Field(default_factory=list)
    recommended_action: Optional[str] = None
    source: str = "aletheor-core"


class SmsCheckResponse(BaseModel):
    verdict: str = "UNKNOWN"
    safety_score: int = 50
    risk_level: str = "UNKNOWN"
    categories: List[str] = Field(default_factory=list)
    summary: str = ""
    explanation: str = ""
    reasons: List[ReasonItem] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    links: List[LinkAnalysis] = Field(default_factory=list)
    detected_phone_numbers: List[str] = Field(default_factory=list)
    analysis_mode: str = "offline"
    ai_meta: Dict[str, Any] = Field(default_factory=dict)
    disclaimer: str = ""


class HealthResponse(BaseModel):
    status: str
    version: str
    ai_enabled: bool
    ai_model: str
    core_url: str
    core_reachable: bool
