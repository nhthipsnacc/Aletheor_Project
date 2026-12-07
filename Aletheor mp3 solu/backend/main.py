"""
### File: backend/main.py
ALETHEOR MP3 CHECKER - FastAPI Application
Nhận tệp âm thanh (mp3/wav/m4a...), chuyển giọng nói thành văn bản, phân tích nội dung
bằng AI, điều phối mọi liên kết nói ra qua aletheor-core và hợp nhất thành phán quyết
cuối cùng kèm hướng xử lý cụ thể.
"""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from config import BACKEND_DIR, BASE_DIR, settings
from schemas import (
    AudioCheckResponse,
    AudioMeta,
    HealthResponse,
    LinkAnalysis,
    TranscriptCheckRequest,
)
from services import ai_analyzer, audio_probe, core_bridge, link_extractor, transcriber, verdict, voice_signals

FRONTEND_DIR = BASE_DIR / "frontend"
SAMPLES_FILE = BACKEND_DIR / "data" / "sample_transcripts.json"

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    description=(
        "Phân tích lừa đảo bằng giọng nói: chuyển mp3 thành văn bản, đưa cho AI đánh giá, "
        "kiểm tra liên kết bằng Aletheor Core và hợp nhất thành hướng xử lý cụ thể."
    ),
)

if FRONTEND_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIR)), name="assets")


def _extension(filename: str) -> str:
    return Path(filename or "").suffix.lower().lstrip(".")


def _read_upload(upload: UploadFile) -> bytes:
    try:
        return upload.file.read()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Không đọc được tệp tải lên: {exc}") from exc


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


def _analyze_links(targets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Phân tích các liên kết nói ra trong lời nói (song song, có ngân sách thời gian)."""
    if not targets:
        return []
    results = core_bridge.analyze_links(targets)
    merged: List[Dict[str, Any]] = []
    for index, item in enumerate(targets):
        result = dict(results[index]) if index < len(results) else {}
        result.update({"raw": item.get("raw", ""), "url": item.get("url", ""), "host": item.get("host", "")})
        merged.append(result)
    return merged


def _analyze_text(
    transcript: str,
    caller: str,
    note: str,
    consent_ai: bool,
    observations: List[Dict[str, str]],
    targets: List[Dict[str, Any]],
    model: str = "",
) -> tuple:
    """Chạy SONG SONG: phân tích AI và phân tích liên kết (hai việc độc lập nhau)."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        ai_future = pool.submit(
            ai_analyzer.analyze_transcript,
            transcript,
            caller,
            note,
            consent_ai,
            observations,
            model,
        )
        link_future = pool.submit(_analyze_links, targets)
        ai_result = ai_future.result()
        link_results = link_future.result()
    return ai_result, link_results


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(
        status="ok",
        version=settings.VERSION,
        ai_enabled=settings.ai_ready(),
        ai_model=settings.GEMINI_MODEL,
        transcription_enabled=settings.transcribe_ready(),
        transcription_backends=transcriber.available_backends(),
        core_url=settings.CORE_BASE_URL,
        core_reachable=core_bridge.core_health(),
        available_models=settings.model_choices(),
        default_model=settings.DEFAULT_MODEL,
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


@app.post("/api/v1/check-audio", response_model=AudioCheckResponse)
def check_audio(
    file: UploadFile = File(..., description="Tệp âm thanh: mp3, wav, m4a, ogg, webm..."),
    caller_id: str = Form(default="", description="Số điện thoại / tên người gọi hiển thị trên máy"),
    note: str = Form(default="", description="Ghi chú tự do của người dùng về cuộc gọi"),
    consent_ai: bool = Form(default=False, description="Đồng ý gửi tệp âm thanh tới dịch vụ AI"),
    backend: str = Form(default="auto", description="auto | gemini-audio | groq-whisper"),
    model: str = Form(default="", description="Model Gemini do người dùng chọn"),
) -> AudioCheckResponse:
    started = time.perf_counter()
    extension = _extension(file.filename)
    if extension not in settings.ALLOWED_AUDIO_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Định dạng '{extension or 'không rõ'}' không được hỗ trợ. "
                f"Các định dạng hỗ trợ: {', '.join(settings.ALLOWED_AUDIO_EXTENSIONS)}."
            ),
        )

    data = _read_upload(file)
    if not data:
        raise HTTPException(status_code=400, detail="Tệp âm thanh rỗng.")
    if len(data) > settings.MAX_AUDIO_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Tệp vượt quá giới hạn {settings.MAX_AUDIO_BYTES // (1024 * 1024)} MB.",
        )

    probe = audio_probe.probe_audio(data, file.filename or "audio.mp3")
    audio_meta = AudioMeta(
        filename=probe.get("filename", ""),
        size_bytes=int(probe.get("size_bytes", 0)),
        format=probe.get("format", "unknown"),
        duration_seconds=float(probe.get("duration_seconds", 0.0)),
        bitrate_kbps=int(probe.get("bitrate_kbps", 0)),
        sample_rate_hz=int(probe.get("sample_rate_hz", 0)),
        channels=probe.get("channels", ""),
        probe_ok=bool(probe.get("probe_ok")),
        probe_note=probe.get("probe_note", ""),
        recording_profile=probe.get("recording_profile", ""),
    )

    speech = transcriber.transcribe(data, file.filename or "audio.mp3", consent_ai, backend, model)
    transcript = (speech.get("transcript") or "").strip()
    if not transcript:
        raise HTTPException(
            status_code=422,
            detail=(
                speech.get("error")
                or "Không nhận được lời nói trong tệp âm thanh. "
                "Hãy thử lại với tệp rõ tiếng hơn hoặc dùng chế độ chép lời thủ công."
            ),
        )
    transcript = transcript[: settings.MAX_TRANSCRIPT_CHARS]

    artifacts = link_extractor.summarize_artifact_signals(transcript)
    observations = voice_signals.observe(transcript)
    targets = artifacts["links"][: settings.MAX_LINKS]
    ai_result, link_results = _analyze_text(
        transcript, caller_id, note, consent_ai, observations, targets, model
    )

    fused = verdict.fuse(ai_result["analysis"], link_results, artifacts, observations)

    return AudioCheckResponse(
        verdict=fused["verdict"],
        safety_score=fused["safety_score"],
        risk_level=fused["risk_level"],
        categories=fused["categories"],
        summary=fused["summary"],
        explanation=fused["explanation"],
        reasons=[{"badge": item["badge"], "detail": item["detail"]} for item in fused["reasons"]],
        recommended_actions=fused["recommended_actions"],
        voice_signals=[{"badge": item["code"], "detail": item["detail"]} for item in observations],
        evidence=[
            {"label": item["label"], "quote": item["quote"], "comment": item.get("comment", "")}
            for item in fused["evidence"]
        ],
        uncertainties=fused["uncertainties"],
        transcript=transcript,
        transcript_language=speech.get("language", ""),
        transcript_source=speech.get("backend", "manual"),
        audio_meta=audio_meta,
        links=[_to_link_analysis(item) for item in link_results],
        detected_phone_numbers=artifacts.get("phone_numbers", [])[: settings.MAX_PHONES],
        detected_account_numbers=artifacts.get("card_like_numbers", [])[: settings.MAX_PHONES],
        detected_bank_accounts=artifacts.get("card_like_numbers", [])[: settings.MAX_PHONES],
        analysis_mode="ai+core" if ai_result["meta"].get("ai_used") else "observation-only",
        ai_meta={
            **ai_result["meta"],
            "caller_analysis": fused.get("caller_analysis", ""),
            "confidence": fused.get("confidence", "MEDIUM"),
            "key_signals": fused.get("key_signals", []),
            "decision_source": "ai-labels" if fused.get("ai_decided") else "technical-evidence-only",
            "transcription_cache_hit": bool(speech.get("cache_hit")),
            "audio_prep": speech.get("audio_prep", {}),
            "links_scanned": len(link_results),
            "links_found": len(artifacts.get("links", [])),
            "transcription_latency_ms": speech.get("latency_ms"),
            "total_latency_ms": int((time.perf_counter() - started) * 1000),
        },
        disclaimer=settings.DISCLAIMER,
    )


@app.post("/api/v1/check-transcript", response_model=AudioCheckResponse)
def check_transcript(payload: TranscriptCheckRequest) -> AudioCheckResponse:
    """Phân tích lời nói đã được chép sẵn (dùng khi không có tệp âm thanh hoặc không có khóa AI)."""
    started = time.perf_counter()
    transcript = (payload.transcript or "").strip()
    if not transcript:
        raise HTTPException(status_code=400, detail="Nội dung lời nói không được để trống.")
    transcript = transcript[: settings.MAX_TRANSCRIPT_CHARS]

    artifacts = link_extractor.summarize_artifact_signals(transcript)
    observations = voice_signals.observe(transcript)
    targets = artifacts["links"][: settings.MAX_LINKS]
    ai_result, link_results = _analyze_text(
        transcript,
        payload.caller_id,
        payload.note,
        payload.consent_ai,
        observations,
        targets,
        payload.model,
    )

    fused = verdict.fuse(ai_result["analysis"], link_results, artifacts, observations)

    return AudioCheckResponse(
        verdict=fused["verdict"],
        safety_score=fused["safety_score"],
        risk_level=fused["risk_level"],
        categories=fused["categories"],
        summary=fused["summary"],
        explanation=fused["explanation"],
        reasons=[{"badge": item["badge"], "detail": item["detail"]} for item in fused["reasons"]],
        recommended_actions=fused["recommended_actions"],
        voice_signals=[{"badge": item["code"], "detail": item["detail"]} for item in observations],
        evidence=[
            {"label": item["label"], "quote": item["quote"], "comment": item.get("comment", "")}
            for item in fused["evidence"]
        ],
        uncertainties=fused["uncertainties"],
        transcript=transcript,
        transcript_language="",
        transcript_source="manual",
        audio_meta=AudioMeta(),
        links=[_to_link_analysis(item) for item in link_results],
        detected_phone_numbers=artifacts.get("phone_numbers", [])[: settings.MAX_PHONES],
        detected_account_numbers=artifacts.get("card_like_numbers", [])[: settings.MAX_PHONES],
        detected_bank_accounts=artifacts.get("card_like_numbers", [])[: settings.MAX_PHONES],
        analysis_mode="ai+core" if ai_result["meta"].get("ai_used") else "observation-only",
        ai_meta={
            **ai_result["meta"],
            "caller_analysis": fused.get("caller_analysis", ""),
            "confidence": fused.get("confidence", "MEDIUM"),
            "key_signals": fused.get("key_signals", []),
            "decision_source": "ai-labels" if fused.get("ai_decided") else "technical-evidence-only",
            "links_scanned": len(link_results),
            "links_found": len(artifacts.get("links", [])),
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
            "detail": "Đã xảy ra lỗi khi phân tích tệp âm thanh.",
            "error": str(exc)[:300],
        },
    )
