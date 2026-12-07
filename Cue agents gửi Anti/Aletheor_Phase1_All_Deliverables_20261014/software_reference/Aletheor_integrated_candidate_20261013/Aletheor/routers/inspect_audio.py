from __future__ import annotations
import asyncio
import json
import os
import sys
import tempfile
import threading
import time
from pathlib import Path
from fastapi import APIRouter, File, HTTPException, UploadFile
from starlette.background import BackgroundTask
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool
from database.db import save_inspection
from database.models import InspectionResult
from services.nlp_service import analyze_text
from services.scorer import score_result

router = APIRouter(tags=["inspection"])
BASE_DIR = Path(__file__).resolve().parents[1]
ALLOWED_SUFFIXES = {".mp3", ".wav", ".m4a", ".ogg", ".flac", ".webm"}
AUDIO_SLOTS = threading.BoundedSemaphore(1)  # finite queue: zero waiting jobs; excess requests get 429
MAX_TIMEOUT_SECONDS = 240


def _max_upload_bytes() -> int:
    try:
        megabytes = int(os.getenv("MAX_AUDIO_UPLOAD_MB", os.getenv("MAX_UPLOAD_MB", "12")))
    except ValueError:
        megabytes = 12
    return max(1, min(megabytes, 12)) * 1024 * 1024


def _timeout_seconds() -> int:
    try:
        configured = int(os.getenv("AUDIO_TIMEOUT_SECONDS", str(MAX_TIMEOUT_SECONDS)))
    except ValueError:
        configured = MAX_TIMEOUT_SECONDS
    return max(10, min(configured, MAX_TIMEOUT_SECONDS))


def _check_filename(file: UploadFile) -> str:
    suffix = Path(file.filename or "").suffix.lower()
    if suffix not in ALLOWED_SUFFIXES:
        raise HTTPException(status_code=415, detail="Định dạng hỗ trợ: mp3, wav PCM, m4a, ogg, flac, webm audio.")
    return suffix


async def _read_limited(file: UploadFile) -> bytes:
    limit = _max_upload_bytes()
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(status_code=413, detail=f"Âm thanh vượt giới hạn {limit // (1024 * 1024)} MB.")
    if not data:
        raise HTTPException(status_code=422, detail="Tệp audio rỗng.")
    return data


def _save_temp(data: bytes, suffix: str) -> str:
    fd, path = tempfile.mkstemp(prefix="aletheor-audio-", suffix=suffix)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass  # mkstemp creates owner-only files on supported platforms
        with os.fdopen(fd, "wb") as temp:
            temp.write(data)
        return path
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def _safe_worker_env() -> dict[str, str]:
    # Do not pass Gemini keys or unrelated application secrets to the isolated worker.
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
               "LOCALAPPDATA", "APPDATA", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
               "PYTHONPATH", "PYTHONHOME", "XDG_CACHE_HOME", "HF_HOME", "HF_HUB_CACHE",
               "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "AUDIO_MODEL", "AUDIO_LANGUAGE",
               "MAX_AUDIO_DURATION_SECONDS"}
    return {key: value for key, value in os.environ.items() if key in allowed}


def _make_result(transcript: dict) -> dict:
    recognized = str(transcript.get("transcript") or "").strip()
    if recognized:
        analysis = analyze_text(recognized)
        for signal in ("content", "social_engineering"):
            item = analysis["evidence"].get("signals", {}).get(signal)
            if isinstance(item, dict) and item.get("status") in {"CHECKED_CLEAR", "OBSERVED_RISK"}:
                item["source"] = "audio_asr_keyword_rules"
                item["reason"] = "Đánh giá heuristic trên transcript ASR; có thể mất/nhận sai lời nói."
                item["confidence"] = "low"
    else:
        analysis = {
            "metrics": {"domain_age": None, "infrastructure": None, "code_behavior": None,
                        "social_engineering": None, "community_trust": None},
            "flags": [],
            "evidence": {
                "signals": {
                    "domain_age": {"status": "NOT_APPLICABLE", "source": "server_modality_policy",
                                   "reason": "Audio không chứa hostname để đo tuổi domain."},
                    "tls": {"status": "NOT_APPLICABLE", "source": "server_modality_policy",
                            "reason": "Audio không tạo kết nối TLS tới đích."},
                    "content": {"status": "UNKNOWN", "source": "audio_transcription",
                                "reason": "Không có transcript đủ nội dung để phân tích."},
                    "social_engineering": {"status": "UNKNOWN", "source": "audio_transcription",
                                           "reason": "Không có transcript đủ nội dung để phân tích."},
                    "community_trust": {"status": "NOT_APPLICABLE", "source": "server_modality_policy",
                                        "reason": "Audio không kèm danh tính/nguồn có thể đối chiếu tín nhiệm."},
                },
                "coverage": {"errors": {"content": "empty_transcript",
                                         "social_engineering": "empty_transcript"}},
            },
            "summary": "Không có transcript để đánh giá nội dung; kết quả không kết luận an toàn.",
        }
    scored = score_result("audio", analysis["metrics"], analysis["flags"],
                          {**analysis["evidence"], "transcription": transcript},
                          analysis["summary"] if analysis["flags"] or not recognized else "Đã bóc tách âm thanh; chưa khớp quy tắc rủi ro trong lời nói.")
    scored["inspection_id"] = save_inspection(scored)
    return scored


async def _start_worker(temp_path: str):
    return await asyncio.create_subprocess_exec(
        sys.executable, "-m", "services.audio_worker", temp_path,
        cwd=str(BASE_DIR), env=_safe_worker_env(),
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )


def _unlink_temp(path: str | None) -> None:
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


async def _reap_worker(process, temp_path: str | None) -> None:
    # Fail closed: if the OS has not confirmed kill within 5s, retain the slot and file
    # until this reaper observes process exit instead of starting a second worker.
    try:
        await process.wait()
    finally:
        _unlink_temp(temp_path)
        AUDIO_SLOTS.release()


async def _cleanup_audio_job(job: dict) -> None:
    state = job["state"]
    if state["done"] or state["reaping"]:
        return
    state["reaping"] = True
    process, temp_path = job["process"], job["path"]
    if process is not None and process.returncode is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(asyncio.shield(process.wait()), timeout=5)
        except asyncio.TimeoutError:
            asyncio.create_task(_reap_worker(process, temp_path))
            state["done"] = True
            return
        except asyncio.CancelledError:
            asyncio.create_task(_reap_worker(process, temp_path))
            state["done"] = True
            raise
    _unlink_temp(temp_path)
    AUDIO_SLOTS.release()
    state["done"] = True


async def _worker_events(process, deadline: float):
    assert process.stdout is not None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError
        line = await asyncio.wait_for(process.stdout.readline(), timeout=remaining)
        if not line:
            break
        try:
            event = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise RuntimeError("Worker trả dữ liệu nội bộ không hợp lệ.")
        if isinstance(event, dict):
            yield event
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise asyncio.TimeoutError
    await asyncio.wait_for(process.wait(), timeout=remaining)


def _transcript_from_events(events: list[dict]) -> dict:
    metadata, segments, parts = {}, [], []
    for event in events:
        if event.get("event") == "meta":
            metadata = {key: value for key, value in event.items() if key != "event"}
        elif event.get("event") == "worker_limits":
            metadata["worker_resource_limits"] = event.get("limits")
        elif event.get("event") == "segment":
            segment = {key: value for key, value in event.items() if key != "event"}
            segments.append(segment)
            parts.append(str(event.get("text", "")))
    return {"transcript": " ".join(parts)[:20_000], "segments": segments, **metadata}


def _worker_error(event: dict) -> HTTPException:
    code = event.get("code")
    status = event.get("status_code", 500)
    if code not in {"invalid_audio", "unsupported_codec", "unsupported_format", "audio_too_long", "model_unavailable", "processing_error"}:
        status = 500
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = 500
    if status not in {413, 415, 422, 500, 503}:
        status = 500
    detail = str(event.get("detail") or "Không thể xử lý audio.")[:300]
    return HTTPException(status_code=status, detail=detail)


@router.post("/inspect/audio", response_model=InspectionResult)
async def inspect_audio(file: UploadFile = File(...)):
    suffix = _check_filename(file)
    if not AUDIO_SLOTS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Audio đang được xử lý; không có hàng đợi. Thử lại sau.", headers={"Retry-After": "2"})
    job = {"path": None, "process": None, "state": {"reaping": False, "done": False}}
    try:
        data = await _read_limited(file)
        job["path"] = _save_temp(data, suffix)
        try:
            job["process"] = await _start_worker(job["path"])
            deadline = time.monotonic() + _timeout_seconds()
            events = []
            async for event in _worker_events(job["process"], deadline):
                if event.get("event") == "error":
                    raise _worker_error(event)
                if event.get("event") in {"meta", "segment", "truncated", "worker_limits"}:
                    events.append(event)
            if job["process"].returncode != 0:
                raise HTTPException(status_code=503, detail="Worker audio kết thúc bất thường; không lưu transcript.")
        except asyncio.TimeoutError as exc:
            raise HTTPException(status_code=504, detail="Audio quá thời hạn; worker riêng đã được yêu cầu dừng.") from exc
        transcript = _transcript_from_events(events)
        return await run_in_threadpool(_make_result, transcript)
    finally:
        await _cleanup_audio_job(job)


@router.post("/inspect/audio/stream")
async def inspect_audio_stream(file: UploadFile = File(...)):
    """NDJSON stream. A single isolated process is killed on timeout or disconnect."""
    suffix = _check_filename(file)
    if not AUDIO_SLOTS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="Audio đang được xử lý; không có hàng đợi. Thử lại sau.", headers={"Retry-After": "2"})
    try:
        data = await _read_limited(file)
        temp_path = _save_temp(data, suffix)
    except BaseException:
        AUDIO_SLOTS.release()
        raise

    job = {"path": temp_path, "process": None, "state": {"reaping": False, "done": False}}

    async def cleanup():
        await _cleanup_audio_job(job)

    async def events():
        collected = []
        try:
            yield json.dumps({"event": "progress", "message": "Đang xác thực container/codec và thời lượng (tối đa 120 giây)…"}, ensure_ascii=False) + "\n"
            job["process"] = await _start_worker(temp_path)
            deadline = time.monotonic() + _timeout_seconds()
            async for event in _worker_events(job["process"], deadline):
                if event.get("event") == "error":
                    yield json.dumps({"event": "error", "detail": event.get("detail", "Không thể xử lý audio.")}, ensure_ascii=False) + "\n"
                    return
                if event.get("event") in {"meta", "segment", "truncated", "worker_limits"}:
                    collected.append(event)
                    if event.get("event") != "worker_limits":
                        yield json.dumps(event, ensure_ascii=False) + "\n"
            if job["process"].returncode != 0:
                yield json.dumps({"event": "error", "detail": "Worker audio kết thúc bất thường."}, ensure_ascii=False) + "\n"
                return
            try:
                result = await run_in_threadpool(_make_result, _transcript_from_events(collected))
            except Exception:
                yield json.dumps({"event": "error", "detail": "Không lưu được kết quả; nội dung không được ghi log."}, ensure_ascii=False) + "\n"
                return
            yield json.dumps({"event": "result", "data": result}, ensure_ascii=False) + "\n"
        except asyncio.TimeoutError:
            yield json.dumps({"event": "error", "detail": "Audio quá thời hạn; worker riêng đã được yêu cầu dừng."}, ensure_ascii=False) + "\n"
        except Exception:
            yield json.dumps({"event": "error", "detail": "Không thể khởi chạy/xử lý audio."}, ensure_ascii=False) + "\n"
        finally:
            await cleanup()

    return StreamingResponse(events(), media_type="application/x-ndjson",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
                             background=BackgroundTask(cleanup))
