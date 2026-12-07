import json
import sys

import requests

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

API = "http://127.0.0.1:8100/api/v1/check-sms"

CASES = [
    {
        "label": "Giao dich hop le",
        "sender_name": "Vietcombank",
        "message": "GD 150.000 VND tuyen dich 0123 4567 8901 luc 14:05 20/10. So du TK: 5.250.000 VND. Quay so 1900 5454 neu can tro giup.",
    },
    {
        "label": "Gia mao ngan hang - doi OTP",
        "sender_name": "Vietcombank CSKH",
        "phone_number": "0901234567",
        "message": "Khanh cap! Tai khoan cua quy vi bi tam dung. Vui long xac thuc OTP va mat khau trong 30 phut tai https://vietcombank-secure.example.com/verify de tranh bi khoa.",
    },
    {
        "label": "Bao lanh thu hoi tai san gia",
        "sender_name": "Cong an nhan dan",
        "phone_number": "+84901234567",
        "message": "THONG BAO: Quy vi bi toi pham toi pham gia ho so doi 19. Tran phi phat 2.000.000 VND. So tai khoan 0123456789 ngan hang ABB. Vui long nhap tien truoc 17h de tranh bi tam giam.",
    },
    {
        "label": "Ca cuoc truc tuyen",
        "sender_name": "BET888",
        "message": "Chao ban! Nhan vien moi duoc thuong 200k, nang tien nhanh 1-3 phut. Vao nha cai https://bet888.example.com de nhan khuyen mai.",
    },
    {
        "label": "Viec lam online - giat don",
        "sender_name": "Shopee Support",
        "phone_number": "0987654321",
        "message": "Cong viec online lam hang nhom: dat don Shopee, hoa hong 35% moi don, lam 100 don moi nhan 5 trieu. Lien he Zalo 0901.234.567 de nhan cong viec ngay hom nay.",
    },
]

for case in CASES:
    payload = {
        "sender_name": case.get("sender_name", ""),
        "phone_number": case.get("phone_number", ""),
        "message": case["message"],
        "consent_ai": True,
    }
    response = requests.post(API, json=payload, timeout=180)
    data = response.json()
    meta = data.get("ai_meta", {})
    print("=" * 78)
    print(f"{case['label']}: {data['verdict']} ({data['safety_score']}/100) | mode={data['analysis_mode']} | model={meta.get('model')} | {meta.get('total_latency_ms')} ms")
    print("  categories:", data.get("categories"))
    print("  summary:", data.get("summary", "")[:220])
    print("  sender_analysis:", str(meta.get("sender_analysis", ""))[:200])
    for reason in data.get("reasons", [])[:4]:
        print(f"   - [{reason['badge']}] {reason['detail'][:150]}")
    for action in data.get("recommended_actions", [])[:3]:
        print(f"   => {action[:150]}")
    for link in data.get("links", []):
        print(f"   LINK {link['host']}: {link['verdict']} {link['trust_score']} {link['threat_type']}")
