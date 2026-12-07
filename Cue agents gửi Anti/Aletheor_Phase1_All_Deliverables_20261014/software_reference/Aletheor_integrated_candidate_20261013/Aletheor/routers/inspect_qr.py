from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

from fastapi import APIRouter, File, HTTPException, UploadFile
from database.db import save_inspection
from database.models import InspectionResult
from services.osint_service import inspect_url
from services.scorer import score_result

router = APIRouter(tags=["inspection"])
ALLOWED = {"image/png", "image/jpeg"}
BASE_DIR = Path(__file__).resolve().parents[1]
QR_SLOTS = threading.BoundedSemaphore(1)  # one child process per API process; no queued jobs
QR_TIMEOUT_SECONDS = 8
QR_MAX_WORKER_OUTPUT = 64 * 1024
QR_OS_ADDRESS_SPACE_BYTES = 1536 * 1024 * 1024


def _max_upload_bytes() -> int:
    try:
        megabytes = int(os.getenv("MAX_UPLOAD_MB", "12"))
    except ValueError:
        megabytes = 12
    return max(1, min(megabytes, 12)) * 1024 * 1024


def _safe_worker_env() -> dict[str, str]:
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
               "LOCALAPPDATA", "APPDATA", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
               "PYTHONPATH", "PYTHONHOME", "OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS"}
    env = {key: value for key, value in os.environ.items() if key in allowed}
    env.update({"OMP_NUM_THREADS": "1", "OPENBLAS_NUM_THREADS": "1"})
    return env


def _write_temp(data: bytes) -> str:
    fd, path = tempfile.mkstemp(prefix="aletheor-qr-", suffix=".img")
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as target:
            target.write(data)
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


def _unlink_temp(path: str | None) -> None:
    if path:
        try:
            os.unlink(path)
        except OSError:
            pass


async def _decode_in_worker(data: bytes, ownership: dict[str, bool]) -> tuple[dict, dict]:
    temp_path = _write_temp(data)
    process = None
    deadline = asyncio.get_running_loop().time() + QR_TIMEOUT_SECONDS
    try:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        process = await asyncio.wait_for(
            asyncio.create_subprocess_exec(
                sys.executable, "-m", "services.qr_worker", temp_path,
                cwd=str(BASE_DIR), env=_safe_worker_env(),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            ),
            timeout=remaining,
        )
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=remaining)
        if len(stdout) > QR_MAX_WORKER_OUTPUT:
            raise HTTPException(status_code=503, detail="QR worker vượt giới hạn output nội bộ.")
        try:
            message = json.loads(stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=503, detail="QR worker trả dữ liệu nội bộ không hợp lệ.") from exc
        if process.returncode != 0 or not isinstance(message, dict) or not message.get("ok"):
            error = str(message.get("error") or "Không thể giải mã QR.") if isinstance(message, dict) else "Không thể giải mã QR."
            status = 422 if process.returncode == 2 else 503
            raise HTTPException(status_code=status, detail=error[:240])
        result = message.get("result")
        limits = message.get("resource_limits")
        if not isinstance(result, dict):
            raise HTTPException(status_code=503, detail="QR worker thiếu kết quả hợp lệ.")
        return result, limits if isinstance(limits, dict) else {"status": "unavailable"}
    except asyncio.TimeoutError as exc:
        reaping = await _stop_worker(process, temp_path, ownership)
        if reaping:
            raise HTTPException(status_code=504, detail="QR worker quá thời hạn và đang được thu hồi.") from exc
        raise HTTPException(status_code=504, detail="QR worker vượt hard timeout 8 giây; worker đã được yêu cầu dừng.") from exc
    except asyncio.CancelledError:
        await _stop_worker(process, temp_path, ownership)
        raise
    finally:
        if not ownership["reaper_owns_slot"]:
            _unlink_temp(temp_path)


async def _stop_worker(process, temp_path: str, ownership: dict[str, bool]) -> bool:
    if process is None or process.returncode is not None:
        return False
    try:
        process.kill()
    except ProcessLookupError:
        pass
    try:
        await asyncio.wait_for(asyncio.shield(process.wait()), timeout=5)
        return False
    except (asyncio.TimeoutError, asyncio.CancelledError):
        # Reaper owns both the temp file and the semaphore until exit is confirmed.
        ownership["reaper_owns_slot"] = True
        asyncio.create_task(_reap_worker(process, temp_path))
        return True


async def _reap_worker(process, temp_path: str | None) -> None:
    try:
        await process.wait()
    finally:
        _unlink_temp(temp_path)
        try:
            QR_SLOTS.release()
        except ValueError:
            pass


@router.post("/inspect/qr", response_model=InspectionResult)
async def inspect_qr(file: UploadFile = File(...)):
    if file.content_type not in ALLOWED:
        raise HTTPException(status_code=415, detail="Chỉ chấp nhận ảnh PNG hoặc JPEG.")
    max_bytes = _max_upload_bytes()
    data = await file.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise HTTPException(status_code=413, detail=f"Ảnh vượt giới hạn {max_bytes // (1024 * 1024)} MB.")
    if not QR_SLOTS.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="QR đang được xử lý; không có hàng đợi. Thử lại sau.", headers={"Retry-After": "2"})
    ownership = {"reaper_owns_slot": False}
    try:
        decoded, worker_limits = await _decode_in_worker(data, ownership)
    finally:
        if not ownership["reaper_owns_slot"]:
            QR_SLOTS.release()

    flags: list[dict[str, str]] = []
    metrics = {"domain_age": None, "infrastructure": None, "code_behavior": None,
               "social_engineering": None, "community_trust": None}
    signals = {}
    evidence = {
        "qr": decoded,
        "qr_worker": {"isolation": "subprocess", "timeout_seconds": QR_TIMEOUT_SECONDS,
                      "resource_limits": worker_limits},
    }
    summary = "Đã giải mã payload QR tại máy cục bộ; người nhận/đích chưa xác minh."
    if decoded["payload_type"] == "url":
        try:
            url_result = inspect_url(decoded["payload"])
            metrics = url_result["metrics"]
            flags.extend(url_result["flags"])
            evidence["url_inspection"] = url_result["evidence"]
            signals = url_result["evidence"].get("signals", {})
            evidence["coverage"] = url_result["evidence"]["coverage"]
            summary = "QR chứa URL; chỉ phân tích chuỗi cục bộ, không mở hay xác minh đích qua mạng."
        except ValueError as exc:
            signals = {name: {"status": "UNKNOWN", "source": "qr_url_validation",
                              "reason": "URL bị từ chối; signal chưa được xác minh.", "confidence": "unknown"}
                       for name in ("domain_age", "tls", "content", "social_engineering", "community_trust")}
            evidence["coverage"] = {"errors": {name: "url_rejected" for name in signals}}
            flags.append({"severity": "medium", "title": "URL trong QR chưa được xác minh",
                          "detail": f"URL không vượt qua kiểm tra cú pháp/chính sách cổng ({str(exc)[:160]}). Không có request mạng nào được thực hiện.",
                          "category": "url_inspection"})
    else:
        na = {"status": "NOT_APPLICABLE", "source": "server_modality_policy",
              "reason": "QR không chứa URL; không có hostname hoặc TLS endpoint để kiểm tra."}
        unknown_content = {"status": "UNKNOWN", "source": "qr_decode_only",
                           "reason": "Payload được giải mã nhưng chưa chạy phân tích nội dung/social.", "confidence": "unknown"}
        signals = {"domain_age": dict(na), "tls": dict(na), "content": dict(unknown_content),
                   "social_engineering": dict(unknown_content),
                   "community_trust": {"status": "NOT_APPLICABLE", "source": "server_modality_policy",
                                        "reason": "QR payload không kèm danh tính/nguồn cộng đồng để đối chiếu."}}
        if decoded["payload_type"] == "vietqr":
            transfer = decoded.get("vietqr") or {}
            flags.append({"severity": "medium", "title": "QR thanh toán VietQR",
                          "detail": "Mã chứa dữ liệu chuyển khoản. Đối chiếu tên người nhận và số tiền trong ứng dụng ngân hàng trước khi xác nhận.",
                          "category": "payment_payload"})
            evidence["payment_warning"] = "Aletheor không xác minh danh tính người nhận và không thực hiện giao dịch."
            if transfer.get("bank_bin") not in {"970436", "970415", "970418", "970407", "970422", "970423", "970432", "970416", "970437"}:
                flags.append({"severity": "low", "title": "Mã BIN ngân hàng chưa nhận diện", "detail": "Danh sách nhận diện mẫu có thể chưa đầy đủ.", "category": "vietqr"})

    evidence["signals"] = signals
    scored = score_result("qr", metrics, flags, evidence, summary)
    scored["inspection_id"] = save_inspection(scored)
    return scored
