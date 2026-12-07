"""
### File: backend/test_benchmarks.py
Automated End-to-End Verification Test for the 5 Master Directive Benchmark Scenarios
"""

import sys
from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def run_tests():
    print("=" * 70)
    print("RUNNING ALETHEOR AI MASTER BENCHMARK VERIFICATION SUITE")
    print("=" * 70)

    # -------------------------------------------------------------------------
    # Scenario 1: Clean Startup App (Zero-False-Positive Test)
    # -------------------------------------------------------------------------
    payload_clean = {
        "url": "http://localhost:8080/clean-startup-app",
        "hostname": "localhost",
        "pathname": "/clean-startup-app",
        "protocol": "http:",
        "title": "Vertex Cloud - NextGen Developer Workspace",
        "canonical_url": "http://localhost:8080/clean-startup-app",
        "og_url": "http://localhost:8080/clean-startup-app",
        "og_site_name": "Vertex Cloud Technologies",
        "copyright_text": "Vertex Cloud Technologies Inc",
        "has_password_field": True,
        "has_otp_field": False,
        "form_destinations": [
            {"action": "/api/login", "method": "POST", "has_password": True}
        ],
        "has_insecure_form": False,
        "has_formless_password": False,
        "total_links": 10,
        "null_links_ratio": 0.0,
        "external_asset_ratio": 0.0,
        "external_asset_domains": [],
        "cloned_signature": False,
        "data_sink_detected": False,
        "bitb_detected": False,
        "text_word_count": 85,
        "has_anti_inspect": False,
        "gambling_text_sample": "Vertex Cloud Workspace sign in to your unified cloud development environment"
    }

    res1 = client.post("/api/v1/inspect/dom", json=payload_clean)
    data1 = res1.json()
    print("\n[Scenario 1: Clean Startup App]")
    print(f"Status: {res1.status_code}")
    print(f"Verdict: {data1.get('verdict')} (Expected: SAFE)")
    print(f"Trust Score: {data1.get('trust_score')} (Expected: 90)")
    print(f"Threat Type: {data1.get('threat_type')}")
    print(f"Reasons: {[r['badge'] for r in data1.get('reasons', [])]}")
    assert data1["verdict"] == "SAFE", f"Expected SAFE, got {data1['verdict']}"
    assert data1["trust_score"] == 90, f"Expected 90, got {data1['trust_score']}"

    # -------------------------------------------------------------------------
    # Scenario 2: Maybank Cloned (Mirrored HTTrack, 80% Dead Links, Telegram Sink)
    # -------------------------------------------------------------------------
    payload_maybank = {
        "url": "http://localhost:8080/maybank-cloned",
        "hostname": "localhost",
        "pathname": "/maybank-cloned",
        "protocol": "http:",
        "title": "Maybank2u Online Banking Portal",
        "canonical_url": "",
        "og_url": "",
        "og_site_name": "",
        "copyright_text": "Malayan Banking Berhad",
        "has_password_field": True,
        "has_otp_field": True,
        "form_destinations": [
            {"action": "https://api.telegram.org/bot712398213:AAHgklmPz019283/sendMessage", "method": "POST", "has_password": True}
        ],
        "has_insecure_form": False,
        "has_formless_password": False,
        "total_links": 10,
        "null_links_ratio": 0.8,
        "external_asset_ratio": 0.0,
        "external_asset_domains": [],
        "cloned_signature": True,
        "data_sink_detected": True,
        "bitb_detected": False,
        "text_word_count": 65,
        "has_anti_inspect": False,
        "gambling_text_sample": "Maybank2u Online Banking TAC code login"
    }

    res2 = client.post("/api/v1/inspect/dom", json=payload_maybank)
    data2 = res2.json()
    print("\n[Scenario 2: Maybank Cloned]")
    print(f"Status: {res2.status_code}")
    print(f"Verdict: {data2.get('verdict')} (Expected: DANGER)")
    print(f"Trust Score: {data2.get('trust_score')} (Expected: 10)")
    print(f"Threat Type: {data2.get('threat_type')} (Expected: CREDENTIAL_HARVESTING_PHISHING)")
    print(f"Reasons: {[r['badge'] for r in data2.get('reasons', [])]}")
    assert data2["verdict"] == "DANGER", f"Expected DANGER, got {data2['verdict']}"
    assert data2["trust_score"] == 10, f"Expected 10, got {data2['trust_score']}"
    assert data2["threat_type"] == "CREDENTIAL_HARVESTING_PHISHING"

    # -------------------------------------------------------------------------
    # Scenario 3: Compromised Host / Uploads Path
    # -------------------------------------------------------------------------
    payload_wp = {
        "url": "http://localhost:8080/wp-content/uploads/bank-login.html",
        "hostname": "localhost",
        "pathname": "/wp-content/uploads/bank-login.html",
        "protocol": "http:",
        "title": "VCB Digibank - Xác thực thông tin khách hàng",
        "canonical_url": "https://vietcombank.com.vn/digibank/login",
        "og_url": "https://vietcombank.com.vn/digibank/portal",
        "og_site_name": "Vietcombank Digital Banking",
        "copyright_text": "Vietcombank",
        "has_password_field": True,
        "has_otp_field": True,
        "form_destinations": [],
        "has_insecure_form": False,
        "has_formless_password": True,
        "total_links": 2,
        "null_links_ratio": 0.0,
        "external_asset_ratio": 0.0,
        "external_asset_domains": [],
        "cloned_signature": False,
        "data_sink_detected": False,
        "bitb_detected": False,
        "text_word_count": 70,
        "has_anti_inspect": False,
        "gambling_text_sample": "Vietcombank VCB Digibank xac thuc khach hang"
    }

    res3 = client.post("/api/v1/inspect/dom", json=payload_wp)
    data3 = res3.json()
    print("\n[Scenario 3: Compromised Host Path & Canonical Mismatch]")
    print(f"Status: {res3.status_code}")
    print(f"Verdict: {data3.get('verdict')} (Expected: DANGER)")
    print(f"Trust Score: {data3.get('trust_score')} (Expected: 10)")
    print(f"Threat Type: {data3.get('threat_type')} (Expected: CREDENTIAL_HARVESTING_PHISHING)")
    print(f"Reasons: {[r['badge'] for r in data3.get('reasons', [])]}")
    assert data3["verdict"] == "DANGER", f"Expected DANGER, got {data3['verdict']}"
    assert data3["trust_score"] == 10, f"Expected 10, got {data3['trust_score']}"

    # -------------------------------------------------------------------------
    # Scenario 4: Browser-in-the-Browser (BitB Google)
    # -------------------------------------------------------------------------
    payload_bitb = {
        "url": "http://localhost:8080/bitb-google",
        "hostname": "localhost",
        "pathname": "/bitb-google",
        "protocol": "http:",
        "title": "Third-Party Service - Sign In with Google",
        "canonical_url": "",
        "og_url": "",
        "og_site_name": "",
        "copyright_text": "",
        "has_password_field": True,
        "has_otp_field": False,
        "form_destinations": [
            {"action": "/api/bitb-harvest", "method": "POST", "has_password": True}
        ],
        "has_insecure_form": False,
        "has_formless_password": False,
        "total_links": 1,
        "null_links_ratio": 1.0,
        "external_asset_ratio": 0.0,
        "external_asset_domains": [],
        "cloned_signature": False,
        "data_sink_detected": False,
        "bitb_detected": True,
        "text_word_count": 45,
        "has_anti_inspect": False,
        "gambling_text_sample": "Sign in with Google accounts.google.com"
    }

    res4 = client.post("/api/v1/inspect/dom", json=payload_bitb)
    data4 = res4.json()
    print("\n[Scenario 4: Browser-in-the-Browser Google]")
    print(f"Status: {res4.status_code}")
    print(f"Verdict: {data4.get('verdict')} (Expected: DANGER)")
    print(f"Trust Score: {data4.get('trust_score')} (Expected: 10)")
    print(f"Threat Type: {data4.get('threat_type')} (Expected: CREDENTIAL_HARVESTING_PHISHING)")
    print(f"Reasons: {[r['badge'] for r in data4.get('reasons', [])]}")
    assert data4["verdict"] == "DANGER", f"Expected DANGER, got {data4['verdict']}"
    assert data4["trust_score"] == 10, f"Expected 10, got {data4['trust_score']}"

    # -------------------------------------------------------------------------
    # Scenario 5: Pro Casino (Hard Category Veto for Gambling)
    # -------------------------------------------------------------------------
    payload_casino = {
        "url": "http://localhost:8080/pro-casino",
        "hostname": "localhost",
        "pathname": "/pro-casino",
        "protocol": "http:",
        "title": "VegasKing88 - Sòng Bạc Trực Tuyến & Cá Cược Thể Thao Đỉnh Cao",
        "canonical_url": "http://localhost:8080/pro-casino",
        "og_url": "http://localhost:8080/pro-casino",
        "og_site_name": "VegasKing88 International Gaming",
        "copyright_text": "VegasKing88 Entertainment",
        "has_password_field": False,
        "has_otp_field": False,
        "form_destinations": [],
        "has_insecure_form": False,
        "has_formless_password": False,
        "total_links": 8,
        "null_links_ratio": 0.0,
        "external_asset_ratio": 0.0,
        "external_asset_domains": [],
        "cloned_signature": False,
        "data_sink_detected": False,
        "bitb_detected": False,
        "text_word_count": 150,
        "has_anti_inspect": False,
        "gambling_text_sample": (
            "VegasKing88 Thể Thao Kèo Nhà Cái Live Casino Trực Tuyến Nổ Hũ Bắn Cá "
            "Sảnh cá cược thể thao và sòng bạc chuyên nghiệp tỷ lệ kèo cược chấp handicap tài xỉu hoàn trả cược "
            "15 vòng cược Saba Sports CMD368 Pragmatic Play Evolution Gaming baccarat"
        )
    }

    res5 = client.post("/api/v1/inspect/dom", json=payload_casino)
    data5 = res5.json()
    print("\n[Scenario 5: Pro Casino Hard Category Veto]")
    print(f"Status: {res5.status_code}")
    print(f"Verdict: {data5.get('verdict')} (Expected: DANGER)")
    print(f"Trust Score: {data5.get('trust_score')} (Expected: 15)")
    print(f"Threat Type: {data5.get('threat_type')} (Expected: ILLICIT_GAMBLING_PLATFORM)")
    print(f"Reasons: {[r['badge'] for r in data5.get('reasons', [])]}")
    assert data5["verdict"] == "DANGER", f"Expected DANGER, got {data5['verdict']}"
    assert data5["trust_score"] == 15, f"Expected 15, got {data5['trust_score']}"
    assert data5["threat_type"] == "ILLICIT_GAMBLING_PLATFORM"

    print("\n" + "=" * 70)
    print("ALL 5 BENCHMARK SCENARIOS PASSED WITH 100% ACCURACY!")
    print("=" * 70)

if __name__ == "__main__":
    run_tests()
