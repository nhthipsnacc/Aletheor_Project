"""Generate benign training artifacts. URL uses the reserved .example TLD."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MOCK_URL = "https://vietcombank-security.example/verify"
MOCK_CALL = """Kịch bản mô phỏng cuộc gọi mạo danh (KHÔNG gọi thật):\n\n\"Alo, tôi gọi từ cơ quan công an. Tài khoản của anh/chị liên quan đến vụ án, cần xác minh ngay trong hôm nay. Đọc mã OTP để chúng tôi phong tỏa tài sản và tránh lệnh bắt tạm giam.\"\n\nMục đích: minh họa dấu hiệu gây áp lực, mạo danh cơ quan chức năng và xin OTP. Không chứa số điện thoại hoặc tài khoản ngân hàng thật.\n"""

def main() -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    (ROOT / "mock_impersonation_call.txt").write_text(MOCK_CALL, encoding="utf-8")
    try:
        import qrcode
        image = qrcode.make(MOCK_URL)
        image.save(ROOT / "mock_malicious_qr.png")
        print("Đã tạo mock_malicious_qr.png (QR hợp lệ, trỏ tới domain .example không hoạt động).")
    except ImportError:
        print("Thiếu qrcode/Pillow; cài `pip install qrcode[pil]` để tạo ảnh QR.")
    print("Đã tạo mock_impersonation_call.txt.")

if __name__ == "__main__":
    main()
