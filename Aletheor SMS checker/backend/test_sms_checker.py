"""
### File: backend/test_sms_checker.py
ALETHEOR SMS CHECKER - End-to-end regression test trên bộ tin nhắn mẫu.
Chạy: python test_sms_checker.py
"""

import json
import sys
from pathlib import Path

import requests

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

API = "http://127.0.0.1:8100/api/v1/check-sms"
SAMPLES = Path(__file__).resolve().parent.parent / "data" / "sample_sms.json"

EXPECTED = {
    "Thông báo giao dịch hợp lệ": "SAFE",
    "Xác nhận đơn hàng Shopee": "SAFE",
    "Giả mạo ngân hàng - đòi OTP": "DANGER",
    "Bảo lãnh thu hồi tài sản giả": "DANGER",
    "Cá cược trực tuyến": "DANGER",
    "Việc làm online - giật đơn": "DANGER",
    "Link rút gọn che giấu đích": "WARNING",
    "Yêu cầu cài ứng dụng độc hại": "DANGER",
}


def main() -> int:
    data = json.loads(SAMPLES.read_text(encoding="utf-8"))
    passed = 0
    failed = 0
    for sample in data["samples"]:
        payload = {
            "sender_name": sample.get("sender_name", ""),
            "phone_number": sample.get("phone_number", ""),
            "message": sample["message"],
            "consent_ai": False,
        }
        try:
            response = requests.post(API, json=payload, timeout=90)
            response.raise_for_status()
            result = response.json()
        except Exception as exc:
            print(f"[!] Lỗi khi kiểm tra '{sample['label']}': {exc}")
            failed += 1
            continue

        expected = EXPECTED.get(sample["label"])
        actual = result.get("verdict")
        ok = expected is None or expected == actual
        passed += 1 if ok else 0
        failed += 0 if ok else 1
        mark = "PASS" if ok else "FAIL"
        print(
            f"[{mark}] {sample['label']}: verdict={actual} (kỳ vọng {expected}) "
            f"score={result.get('safety_score')} mode={result.get('analysis_mode')} "
            f"links={len(result.get('links', []))} reasons={len(result.get('reasons', []))}"
        )
        if not ok:
            for reason in result.get("reasons", [])[:4]:
                print(f"        - [{reason.get('badge')}] {reason.get('detail')}")
    print(f"\nKết quả: {passed} đạt / {failed} không đạt")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
