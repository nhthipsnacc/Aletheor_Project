"""
### File: backend/schemas.py
ALETHEOR MP3 CHECKER - API Contracts
Hợp đồng JSON chuẩn hoá cho API phân tích lời nói lừa đảo.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ReasonItem(BaseModel):
    badge: str = ""
    detail: str = ""


class AudioMeta(BaseModel):
    filename: str = ""
    size_bytes: int = 0
    format: str = ""
    duration_seconds: float = 0.0
    bitrate_kbps: int = 0
    sample_rate_hz: int = 0
    channels: str = ""
    probe_ok: bool = False
    probe_note: str = ""
    recording_profile: str = ""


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


class TranscriptCheckRequest(BaseModel):
    transcript: str = Field(..., min_length=1, description="Văn bản lời nói đã được người dùng chép lại")
    caller_id: str = Field(default="", description="Số điện thoại / tên người gọi hiển thị trên máy")
    note: str = Field(default="", description="Ghi chú tự do của người dùng về cuộc gọi")
    consent_ai: bool = Field(default=False, description="Người dùng đồng ý gửi nội dung tới dịch vụ AI bên ngoài")
    model: str = Field(default="", description="Model Gemini do người dùng chọn (để trống = mặc định)")


class EvidenceItem(BaseModel):
    label: str = ""
    quote: str = ""
    comment: str = ""


class HealthResponse(BaseModel):
    status: str
    version: str
    ai_enabled: bool
    ai_model: str
    transcription_enabled: bool
    transcription_backends: List[str] = Field(default_factory=list)
    core_url: str
    core_reachable: bool
    available_models: List[Dict[str, str]] = Field(default_factory=list)
    default_model: str = ""


class AudioCheckResponse(BaseModel):
    verdict: str = "UNKNOWN"
    safety_score: int = 50
    risk_level: str = "UNKNOWN"
    categories: List[str] = Field(default_factory=list)
    summary: str = ""
    explanation: str = ""
    reasons: List[ReasonItem] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    voice_signals: List[ReasonItem] = Field(default_factory=list, description="Gợi ý quan sát từ từ khóa, chỉ để tham khảo")
    evidence: List[EvidenceItem] = Field(default_factory=list, description="Trích dẫn bằng chứng do AI cung cấp")
    uncertainties: List[str] = Field(default_factory=list)
    transcript: str = ""
    transcript_language: str = ""
    transcript_source: str = ""
    audio_meta: AudioMeta = Field(default_factory=AudioMeta)
    links: List[LinkAnalysis] = Field(default_factory=list)
    detected_phone_numbers: List[str] = Field(default_factory=list)
    detected_account_numbers: List[str] = Field(default_factory=list)
    detected_bank_accounts: List[str] = Field(default_factory=list)
    analysis_mode: str = "offline"
    ai_meta: Dict[str, Any] = Field(default_factory=dict)
    disclaimer: str = ""
