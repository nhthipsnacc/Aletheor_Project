from __future__ import annotations
import io
import re
import warnings
from PIL import Image, UnidentifiedImageError

MAX_IMAGE_BYTES = 12 * 1024 * 1024
MAX_IMAGE_PIXELS = 20_000_000
MAX_IMAGE_SIDE = 10_000
MAX_QR_PAYLOAD_BYTES = 16 * 1024
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
BANKS = {"970436": "Vietcombank", "970415": "VietinBank", "970418": "BIDV", "970407": "Techcombank",
         "970422": "MBBank", "970423": "TPBank", "970432": "VPBank", "970416": "ACB", "970437": "HDBank"}


def _parse_tlv(value: str) -> dict[str, str]:
    items = {}
    i = 0
    while i + 4 <= len(value):
        tag, length = value[i:i+2], value[i+2:i+4]
        if not tag.isdigit() or not length.isdigit():
            break
        size = int(length)
        start, end = i + 4, i + 4 + size
        if end > len(value):
            break
        items[tag] = value[start:end]
        i = end
    return items


def _validated_rgb(data: bytes) -> Image.Image:
    """Validate untrusted image header and frame count before any pixel conversion."""
    if not data or len(data) > MAX_IMAGE_BYTES:
        raise ValueError("Ảnh rỗng hoặc vượt giới hạn 12 MB.")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(io.BytesIO(data))
            if image.format not in {"PNG", "JPEG"}:
                raise ValueError("Chỉ chấp nhận nội dung ảnh PNG/JPEG thực tế.")
            width, height = image.size
            if width <= 0 or height <= 0 or width > MAX_IMAGE_SIDE or height > MAX_IMAGE_SIDE or width * height > MAX_IMAGE_PIXELS:
                raise ValueError("Ảnh vượt giới hạn 20 megapixel hoặc kích thước cạnh cho phép.")
            if getattr(image, "n_frames", 1) != 1 or getattr(image, "is_animated", False):
                raise ValueError("Không chấp nhận ảnh nhiều frame/ảnh động.")
            image.verify()
            image = Image.open(io.BytesIO(data))
            if image.format not in {"PNG", "JPEG"} or image.size != (width, height):
                raise ValueError("Header ảnh không nhất quán.")
            if getattr(image, "n_frames", 1) != 1 or getattr(image, "is_animated", False):
                raise ValueError("Không chấp nhận ảnh nhiều frame/ảnh động.")
            # Dimensions and frame count have been checked before this decompression step.
            return image.convert("RGB")
    except ValueError:
        raise
    except (Image.DecompressionBombError, Image.DecompressionBombWarning) as exc:
        raise ValueError("Ảnh bị từ chối do nguy cơ decompression bomb.") from exc
    except (UnidentifiedImageError, OSError, SyntaxError) as exc:
        raise ValueError("Tệp không phải ảnh PNG/JPEG hợp lệ.") from exc


def inspect_qr_image(data: bytes) -> dict:
    image = _validated_rgb(data)
    try:
        import cv2
        import numpy as np
        cv2.setNumThreads(1)
        array = cv2.cvtColor(np.asarray(image), cv2.COLOR_RGB2BGR)
        detector = cv2.QRCodeDetector()
        payload, points, _ = detector.detectAndDecode(array)
    except Exception as exc:
        raise RuntimeError("Không thể khởi tạo bộ giải mã QR; hãy kiểm tra OpenCV.") from exc
    if not payload:
        try:
            from pyzbar.pyzbar import decode
            decoded = decode(image)
            payload = decoded[0].data.decode("utf-8", errors="replace") if decoded else ""
        except Exception:
            payload = ""
    if not payload:
        raise ValueError("Không đọc được mã QR trong ảnh.")
    if len(payload.encode("utf-8", errors="replace")) > MAX_QR_PAYLOAD_BYTES:
        raise ValueError("Payload QR vượt giới hạn 16 KiB.")
    root = _parse_tlv(payload)
    vietqr = root.get("00") == "01" and root.get("01") in {"11", "12"} and "38" in root
    transfer = {}
    if vietqr:
        merchant = _parse_tlv(root.get("38", ""))
        account_block = _parse_tlv(merchant.get("01", ""))
        bank_bin = account_block.get("00", "")
        transfer = {"guid": merchant.get("00"), "bank_bin": bank_bin,
                    "bank_name": BANKS.get(bank_bin, "Không nhận diện trong danh sách mẫu"),
                    "account_or_alias": account_block.get("01"),
                    "amount": root.get("54"), "currency": root.get("53"),
                    "country": root.get("58"), "merchant_name": root.get("59"),
                    "description": root.get("08")}
    is_url = bool(re.match(r"(?i)^https?://", payload.strip()))
    return {"payload": payload, "payload_type": "url" if is_url else ("vietqr" if vietqr else "text"),
            "vietqr": transfer if vietqr else None,
            "safety_note": "Chỉ giải mã nội dung. URL được phân tích như chuỗi tại máy cục bộ, chưa xác minh qua mạng; không tự mở URL hoặc thực hiện thanh toán."}
