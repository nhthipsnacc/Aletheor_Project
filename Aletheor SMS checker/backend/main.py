"""
### File: backend/main.py
ALETHEOR SMS CHECKER - FastAPI Application
API sàng lọc tin nhắn SMS/chat: phân tích nội dung bằng AI, tự động điều phối
liên kết trong tin nhắn qua dịch vụ aletheor-core và hợp nhất thành phán quyết cuối.
"""

import json
import time
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from config import BASE_DIR, settings
from schemas import HealthResponse, LinkAnalysis, SmsCheckRequest, SmsCheckResponse
from services import ai_analyzer, core_bridge, link_extractor, verdict

FRONTEND_DIR = BASE_DIR / "frontend"
SAMPLES_FILE = BASE_DIR / "data" / "sample_sms.json"

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    description="Sàng lọc tin nhắn SMS/chat lừa đảo bằng AI kết hợp phân tích liên kết của Aletheor Core.",
)

if FRONTEND_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR)), name="assets")


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        version=settings.VERSION,
        ai_enabled=settings.ai_ready(),
        ai_model=settings.GEMINI_MODEL,
        core_url=settings.CORE_BASE_URL,
        core_reachable=core_bridge.core_health(),
    )


@app.get("/api/v1/health", response_model=HealthResponse)
def api_health() -> HealthResponse:
    return health()


@app.get("/api/v1/samples")
def samples() -> Dict[str, Any]:
    if not SAMPLES_FILE.exists():
        return {"samples": []}
    try:
        data = json.loads(SAMPLES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"samples": []}
    return data


def _to_link_analysis(item: Dict[str, Any]) -> LinkAnalysis:
    reasons = [
        {"badge": str(reason.get("badge", "")), "detail": str(reason.get("detail", ""))}
        for reason in (item.get("reasons") or [])
    ]
    return LinkAnalysis(
        raw=str(item.get("raw", "")),
        url=str(item.get("url", "")),
        host=str(item.get("host", "")),
        status=str(item.get("status", "PENDING")),
        verdict=str(item["verdict"]).upper() if item.get("verdict") else None,
        trust_score=item.get("trust_score"),
        threat_type=item.get("threat_type"),
        page_title=item.get("page_title"),
        reasons=reasons,
        recommended_action=item.get("recommended_action"),
        source=str(item.get("source", "aletheor-core")),
    )


@app.post("/api/v1/check-sms", response_model=SmsCheckResponse)
def check_sms(payload: SmsCheckRequest) -> SmsCheckResponse:
    message = (payload.message or "").strip()
    if not message:
        raise HTTPException(status_code=400, detail="Nội dung tin nhắn không được để trống.")
    if len(message) > settings.MAX_MESSAGE_CHARS:
        message = message[: settings.MAX_MESSAGE_CHARS]

    sender = (payload.sender_name or "").strip()[: settings.MAX_SENDER_CHARS]
    phone = (payload.phone_number or "").strip()[: 40]

    started = time.perf_counter()
    artifacts = link_extractor.summarize_artifact_signals(f"{sender}\n{message}")
    extracted = link_extractor.extract_links(message)

    ai_result = ai_analyzer.analyze_sms(sender, phone, message, payload.consent_ai, artifacts)

    link_results: List[Dict[str, Any]] = []
    for item in extracted[: settings.MAX_LINKS]:
        result = core_bridge.analyze_link(item.url)
        result.update({"raw": item.raw, "url": item.url, "host": item.host})
        link_results.append(result)

    fused = verdict.fuse(ai_result["analysis"], link_results, artifacts)

    return SmsCheckResponse(
        verdict=fused["verdict"],
        safety_score=fused["safety_score"],
        risk_level=fused["risk_level"],
        categories=fused["categories"],
        summary=fused["summary"],
        explanation=fused["explanation"],
        reasons=[{"badge": item["badge"], "detail": item["detail"]} for item in fused["reasons"]],
        recommended_actions=fused["recommended_actions"],
        links=[_to_link_analysis(item) for item in link_results],
        detected_phone_numbers=artifacts.get("phone_numbers", []),
        analysis_mode="ai+core" if ai_result["meta"].get("ai_used") else "offline-heuristic",
        ai_meta={
            **ai_result["meta"],
            "sender_analysis": fused.get("sender_analysis", ""),
            "confidence": fused.get("confidence", "MEDIUM"),
            "key_signals": fused.get("key_signals", []),
            "links_scanned": len(link_results),
            "links_found": len(extracted),
            "total_latency_ms": int((time.perf_counter() - started) * 1000),
        },
        disclaimer=settings.DISCLAIMER,
    )


@app.get("/")
def index():
    target = FRONTEND_DIR / "index.html"
    if not target.exists():
        return JSONResponse({"detail": "Không tìm thấy giao diện web."}, status_code=404)
    return FileResponse(str(target))


@app.exception_handler(Exception)
async def unhandled_exception_handler(request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={
            "detail": "Đã xảy ra lỗi khi phân tích tin nhắn.",
            "error": str(exc)[:300],
        },
    )
