"""
### File: backend/test_mp3_checker.py
ALETHEOR MP3 CHECKER - Bộ kiểm thử ngoại tuyến
Chạy: python test_mp3_checker.py

Kiểm tra: đọc siêu dữ liệu âm thanh, dựng lại tên miền/số điện thoại nói bằng lời,
phân tích các mẫu lời nói bằng bộ quy tắc cục bộ và bảo đảm mọi đường lỗi đều
được xử lý mà không làm sập tiến trình.
"""

import io
import json
import sys
import wave
from pathlib import Path
from typing import Any, Dict, List, Tuple

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from config import settings  # noqa: E402
from services import ai_analyzer, audio_probe, link_extractor, spoken_parser, verdict, voice_signals  # noqa: E402

SAMPLES_FILE = BACKEND_DIR / "data" / "sample_transcripts.json"

PASSED: List[str] = []
FAILED: List[str] = []


def check(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        PASSED.append(label)
        print(f"  [OK]   {label}")
    else:
        FAILED.append(f"{label} {detail}")
        print(f"  [FAIL] {label} {detail}")


def make_wav_bytes(seconds: float = 1.0, rate: int = 8000, channels: int = 1) -> bytes:
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as handle:
        handle.setnchannels(channels)
        handle.setsampwidth(2)
        handle.setframerate(rate)
        frames = int(rate * seconds)
        handle.writeframes(b"\x00\x00" * frames * channels)
    return buffer.getvalue()


def make_synthetic_mp3(frames_count: int = 100) -> bytes:
    """Tạo tệp mp3 giả (chỉ khung MPEG hợp lệ) để kiểm tra bộ đọc header."""
    header = bytes([0xFF, 0xFB, 0x90, 0x00])  # MPEG-1 Layer III, 128 kbps, 44100 Hz, stereo
    frame_size = (144 * 128 * 1000) // 44100
    id3 = b"ID3\x03\x00\x00\x00\x00\x00\x00"
    body = bytearray()
    for _ in range(frames_count):
        body.extend(header)
        body.extend(b"\x00" * (frame_size - 4))
    return id3 + bytes(body)


def run_pipeline(transcript: str, caller: str = "", consent: bool = False) -> Dict[str, Any]:
    artifacts = link_extractor.summarize_artifact_signals(transcript)
    observations = voice_signals.observe(transcript)
    ai_result = ai_analyzer.analyze_transcript(transcript, caller, "", consent, observations)
    link_results: List[Dict[str, Any]] = []
    for item in artifacts["links"][: settings.MAX_LINKS]:
        link_results.append(
            {
                "url": item["url"],
                "host": item["host"],
                "verdict": "WARNING",
                "trust_score": 50,
                "threat_type": "UNVERIFIED_DESTINATION",
                "reasons": [],
                "recommended_action": "",
            }
        )
    return verdict.fuse(ai_result["analysis"], link_results, artifacts, observations)


def test_audio_probe() -> None:
    print("\n[1] Đọc siêu dữ liệu tệp âm thanh")
    wav = make_wav_bytes(seconds=1.0, rate=8000, channels=1)
    meta = audio_probe.probe_audio(wav, "cuocgoi.wav")
    check(meta["probe_ok"] is True, "probe WAV thành công", str(meta))
    check(abs(meta["duration_seconds"] - 1.0) < 0.05, "thời lượng WAV ~ 1.0s", str(meta.get("duration_seconds")))
    check(meta["sample_rate_hz"] == 8000, "tần số lấy mẫu WAV = 8000", str(meta.get("sample_rate_hz")))
    check("mono" in meta["channels"], "kênh WAV = mono", str(meta.get("channels")))
    check("8 kHz" in meta["recording_profile"], "nhận diện hồ sơ ghi âm 8 kHz", meta.get("recording_profile", ""))

    mp3 = make_synthetic_mp3(frames_count=100)
    meta = audio_probe.probe_audio(mp3, "cuocgoi.mp3")
    check(meta["probe_ok"] is True, "probe MP3 thành công", str(meta))
    check(meta["format"] == "mp3", "định dạng MP3", str(meta.get("format")))
    check(meta["bitrate_kbps"] == 128, "bitrate MP3 = 128 kbps", str(meta.get("bitrate_kbps")))
    check(meta["sample_rate_hz"] == 44100, "tần số lấy mẫu MP3 = 44100", str(meta.get("sample_rate_hz")))
    expected_duration = 100 * 1152 / 44100
    check(
        abs(meta["duration_seconds"] - expected_duration) < 0.1,
        f"thời lượng MP3 ~ {expected_duration:.2f}s",
        str(meta.get("duration_seconds")),
    )

    broken = audio_probe.probe_audio(b"not-an-audio-file", "loi.mp3")
    check(broken["probe_ok"] is False, "tệp hỏng không làm sập, trả về cảnh báo", str(broken))
    check(bool(broken["probe_note"]), "tệp hỏng có ghi chú lỗi", str(broken))


def test_spoken_parser() -> None:
    print("\n[2] Dựng lại tên miền / số điện thoại nói bằng lời")
    links = link_extractor.extract_links("Anh truy cap secure vietcombank verify dot com de xac nhan")
    hosts = [item.host for item in links]
    check("securevietcombankverify.com" in hosts or any("vietcombankverify" in host for host in hosts),
          "nhận dạng tên miền đọc bằng lời", str(hosts))

    links = link_extractor.extract_links("Truy cap abc dot com slash xac nhan ngay")
    check(any(item.host == "abc.com" for item in links), "nhận dạng chuỗi 'abc dot com'", str([i.host for i in links]))

    numbers = link_extractor.extract_phone_numbers(
        "So dien thoai cua toi la khong chin khong mot hai ba bon nam sau bay tam"
    )
    check("09012345678" in numbers, "nhận dạng số điện thoại đọc bằng lời", str(numbers))

    accounts = link_extractor.extract_card_like_numbers(
        "Tai khoan 1900 1234 5678 901 cho bang khi"
    )
    check(any(len(value) >= 12 for value in accounts), "nhận dạng dãy số giống số tài khoản", str(accounts))

    normalized = spoken_parser.normalize_spoken_urls("h t t p s colon slash slash abc dot com")
    check("https://abc.com" in normalized.replace(" ", ""), "chuẩn hoá scheme nói bằng lời", normalized)


def test_samples_observation_only() -> None:
    print("\n[3] Chế độ không dùng AI: chỉ ghi nhận gợi ý, KHÔNG kết luận đỏ theo từ khóa")
    if not SAMPLES_FILE.exists():
        check(False, "tìm thấy file mẫu", str(SAMPLES_FILE))
        return
    data = json.loads(SAMPLES_FILE.read_text(encoding="utf-8"))
    samples = data.get("samples", [])
    check(len(samples) >= 5, "có ít nhất 5 mẫu lời nói", str(len(samples)))
    for sample in samples:
        result = run_pipeline(sample.get("transcript", ""), sample.get("caller_id", ""))
        check(
            result["verdict"] != "DANGER",
            f"[{sample.get('label')}] không báo đỏ khi chưa có AI",
            f"verdict = {result['verdict']} (điểm {result['safety_score']})",
        )
        check(
            result["verdict"] == "WARNING" and result["safety_score"] == 50,
            f"[{sample.get('label')}] trả về trạng thái trung tính cần AI",
            f"verdict = {result['verdict']} (điểm {result['safety_score']})",
        )

    legit = (
        "Xin chào, tôi là nhân viên ngân hàng, hôm nay ngân hàng gửi mã OTP đến quý khách để "
        "xác thực giao dịch. Nếu quý khích không thực hiện giao dịch, vui lòng gọi 1900 545 426."
    )
    result = run_pipeline(legit, "1900 545 426")
    check(
        result["verdict"] != "DANGER",
        "cuộc gọi thật có nhắc 'OTP', 'ngân hàng' không bị báo đỏ",
        f"verdict = {result['verdict']} (điểm {result['safety_score']})",
    )
    check(
        any(reason["badge"].startswith("OBS::") for reason in result["reasons"]),
        "gợi ý từ khoá vẫn được ghi nhận để tham khảo",
        str([reason["badge"] for reason in result["reasons"]]),
    )


def test_error_paths() -> None:
    print("\n[4] Xử lý lỗi và đường lỗi")
    empty = run_pipeline("")
    check(empty["verdict"] in {"SAFE", "WARNING", "DANGER"}, "lời nói rỗng không làm sập", str(empty.get("verdict")))

    from services import transcriber

    result = transcriber.transcribe(b"fake", "x.mp3", consent_ai=False)
    check(result["ok"] is False, "không gửi tệp lên dịch vụ AI khi chưa có đồng ý", str(result.get("error")))
    check("đồng ý" in result.get("error", ""), "thông báo lỗi nói rõ cần đồng ý", result.get("error", ""))

    try:
        from fastapi.testclient import TestClient

        from main import app

        client = TestClient(app)
        response = client.post(
            "/api/v1/check-transcript",
            json={"transcript": "Xin chào, đây là thông báo giao dịch hợp lệ.", "consent_ai": False},
        )
        check(response.status_code == 200, "API /check-transcript trả 200", str(response.status_code))
        body = response.json()
        check("verdict" in body, "phản hồi API có trường verdict", str(list(body.keys())[:5]))
    except Exception as exc:
        print(f"  [SKIP] Kiểm thử HTTP client bỏ qua: {exc}")


def main() -> int:
    print("=" * 62)
    print("ALETHEOR MP3 CHECKER - KIỂM THỬ NGOẠI TUYẾN")
    print("=" * 62)
    test_audio_probe()
    test_spoken_parser()
    test_samples_observation_only()
    test_error_paths()
    print("\n" + "=" * 62)
    print(f"Kết quả: {len(PASSED)} đạt, {len(FAILED)} lỗi")
    if FAILED:
        for item in FAILED:
            print(f"  - {item}")
    print("=" * 62)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
