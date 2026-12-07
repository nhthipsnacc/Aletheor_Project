import os
from pathlib import Path
from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import FileResponse
from database.db import (delete_all_inspections, delete_inspection, recent_inspections,
                         retention_days)

router = APIRouter(tags=["samples"])
ROOT = Path(__file__).resolve().parents[1]
SAMPLES = {
    "urls": [
        {"id": "vcb-impersonation", "label": "Vietcombank Mạo Danh (mô phỏng)", "url": "https://vietcombank-login.example/verify"},
        {"id": "google-official", "label": "Google Chính Thống", "url": "https://www.google.com"},
    ],
    "texts": [
        {"id": "police-threat", "label": "SMS Đe Dọa Bắt Tạm Giam", "text": "Cơ quan công an thông báo tài khoản của bạn liên quan đến vụ án. Hãy xác minh ngay trong vòng 30 phút qua https://verify-account.example, nếu không sẽ có lệnh bắt tạm giam và phong tỏa tài sản. Không chia sẻ mã OTP."},
        {"id": "shopee-prize", "label": "SMS Trúng Thưởng Shopee", "text": "Chúc mừng! Bạn trúng thưởng Shopee. Nhận quà ngay hôm nay, vui lòng truy cập https://shopee-gift.example và thanh toán phí nhận thưởng để hoàn tất."},
    ],
}


@router.get("/samples")
def get_samples():
    return {**SAMPLES, "safety_note": "Mọi tên miền .example đều dành cho tài liệu minh họa, không phải website thật."}


@router.get("/samples/qr-image")
def get_sample_qr():
    path = ROOT / "test_samples" / "mock_malicious_qr.png"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Chưa có QR mẫu. Chạy python test_samples/generate_mock_assets.py trước.")
    return FileResponse(path, media_type="image/png", filename=path.name)


@router.get("/history")
def get_history(limit: int = Query(default=30, ge=1, le=200)):
    return {"items": recent_inspections(limit), "retention_days": retention_days()}


@router.delete("/history/{inspection_id}")
def delete_history_item(inspection_id: int):
    if inspection_id < 1:
        raise HTTPException(status_code=422, detail="inspection_id phải là số dương.")
    if not delete_inspection(inspection_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy bản ghi lịch sử.")
    return {"deleted": 1, "inspection_id": inspection_id}


@router.delete("/history")
def delete_all_history():
    return {"deleted": delete_all_inspections()}


@router.get("/privacy")
def get_privacy_status():
    server_opt_in = os.getenv("GEMINI_OPT_IN", "false").strip().lower() in {"1", "true", "yes", "on"}
    gemini_enabled = server_opt_in and bool(os.getenv("GEMINI_API_KEY", "").strip())
    return {"local_only_default": True, "gemini_enabled_by_operator": gemini_enabled,
            "gemini_per_request_opt_in_required": True, "retention_days": retention_days(),
            "audio_max_duration_seconds": 120, "audio_max_concurrency": 1, "audio_queue": 0}
