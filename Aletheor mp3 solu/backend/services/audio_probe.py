"""
### File: backend/services/audio_probe.py
ALETHEOR MP3 CHECKER - Audio Metadata Probe
Đọc siêu dữ liệu tệp âm thanh (MP3 / WAV / M4A-ish) bằng thư viện chuẩn Python
để suy ra đặc trưng ghi âm: thời lượng, bitrate, tần số lấy mẫu, số kênh và
hồ sơ bản ghi (gọi thoại nội bộ, VoIP, thu âm chất lượng cao).

Không giải mã âm thanh, không gửi nội dung file ra ngoài: chỉ đọc header.
"""

import os
import struct
from typing import Any, Dict, List, Optional, Tuple

# Bảng bitrate (kbps) cho MPEG-1 Layer III
BITRATE_V1_L3 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0]
# Bảng bitrate (kbps) cho MPEG-2 / MPEG-2.5 Layer III
BITRATE_V2_L3 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0]

SAMPLE_RATES: Dict[int, List[int]] = {
    3: [44100, 48000, 32000, 0],   # MPEG-1
    2: [22050, 24000, 16000, 0],   # MPEG-2
    0: [11025, 12000, 8000, 0],    # MPEG-2.5
}

CHANNEL_MODES = {0: "stereo", 1: "joint stereo", 2: "dual channel", 3: "mono"}

MAGIC = {
    b"ID3": "mp3",
    b"RIFF": "wav",
    b"OggS": "ogg",
    b"fLaC": "flac",
    b"\x1aE\xdf\xa3": "matroska",
    b"\x00\x00\x00\x20ftyp": "m4a",
    b"\xff\xfb": "mp3",
    b"\xff\xf3": "mp3",
    b"\xff\xf2": "mp3",
}


def _syncsafe(payload: bytes) -> int:
    return (
        (payload[0] & 0x7F) << 21
        | (payload[1] & 0x7F) << 14
        | (payload[2] & 0x7F) << 7
        | (payload[3] & 0x7F)
    )


def _detect_format(header: bytes) -> str:
    for magic, name in MAGIC.items():
        if header.startswith(magic):
            return name
    if header[0:2] == b"\xff" and (header[1] & 0xE0) == 0xE0:
        return "mp3"
    if header[4:8] == b"ftyp":
        return "m4a"
    return "unknown"


def _parse_mp3_header(frame: bytes) -> Optional[Dict[str, int]]:
    """Phân tích 4 byte đầu của một khung MPEG Audio."""
    if len(frame) < 4 or frame[0] != 0xFF or (frame[1] & 0xE0) != 0xE0:
        return None
    version_bits = (frame[1] >> 3) & 0x03      # 3 = MPEG1, 2 = MPEG2, 0 = MPEG2.5
    layer_bits = (frame[1] >> 1) & 0x03        # 1 = Layer III
    if layer_bits != 1 or version_bits == 1:
        return None
    bitrate_index = (frame[2] >> 4) & 0x0F
    sample_index = (frame[2] >> 2) & 0x03
    padding = (frame[2] >> 1) & 0x01
    channel_mode = (frame[3] >> 6) & 0x03

    if bitrate_index in (0, 15) or sample_index == 3:
        return None

    if version_bits == 3:
        bitrate = BITRATE_V1_L3[bitrate_index]
        sample_rate = SAMPLE_RATES[3][sample_index]
        samples_per_frame = 1152
    else:
        bitrate = BITRATE_V2_L3[bitrate_index]
        sample_rate = SAMPLE_RATES[version_bits][sample_index]
        samples_per_frame = 576

    if bitrate <= 0 or sample_rate <= 0:
        return None

    if version_bits == 3:
        frame_size = (144 * bitrate * 1000 // sample_rate) + padding
    else:
        frame_size = (72 * bitrate * 1000 // sample_rate) + padding
    if frame_size <= 4:
        return None

    return {
        "bitrate_kbps": bitrate,
        "sample_rate": sample_rate,
        "channels_code": channel_mode,
        "frame_size": frame_size,
        "samples_per_frame": samples_per_frame,
    }


def _probe_mp3(data: bytes) -> Dict[str, Any]:
    offset = 0
    if data[:3] == b"ID3":
        size = _syncsafe(data[6:10]) if len(data) >= 10 else 0
        offset = 10 + size
    limit = min(len(data), offset + 4_000_000)
    index = offset
    header: Optional[Dict[str, int]] = None
    while index < limit - 4:
        if data[index] == 0xFF and (data[index + 1] & 0xE0) == 0xE0:
            parsed = _parse_mp3_header(data[index:index + 4])
            if parsed:
                header = parsed
                break
        index += 1
    if not header:
        return {"format": "mp3", "probe_ok": False, "probe_note": "Không tìm thấy khung MPEG hợp lệ."}

    # Đếm khung để ước lượng thời lượng chính xác hơn CBR
    frame_size = header["frame_size"]
    sample_rate = header["sample_rate"]
    samples_per_frame = header["samples_per_frame"]
    frames = 0
    cursor = index
    audio_bytes = len(data) - index
    while cursor + frame_size <= len(data) and frames < 20000:
        if data[cursor] == 0xFF and (data[cursor + 1] & 0xE0) == 0xE0:
            frames += 1
            cursor += frame_size
        else:
            cursor += 1
    if frames:
        duration = frames * samples_per_frame / sample_rate
    else:
        duration = (audio_bytes * 8) / (header["bitrate_kbps"] * 1000) if header["bitrate_kbps"] else 0.0
    return {
        "format": "mp3",
        "probe_ok": True,
        "duration_seconds": round(duration, 2),
        "bitrate_kbps": header["bitrate_kbps"],
        "sample_rate_hz": sample_rate,
        "channels": CHANNEL_MODES.get(header["channels_code"], "unknown"),
        "frame_count": frames,
    }


def _probe_wav(data: bytes) -> Dict[str, Any]:
    try:
        # Đọc trực tiếp khối RIFF thay vì dùng module wave (chỉ nhận đường dẫn tệp).
        if len(data) < 44 or data[0:4] != b"RIFF" or data[8:12] != b"WAVE":
            return {"format": "wav", "probe_ok": False, "probe_note": "Không đọc được khối RIFF/WAVE."}
        channel = struct.unpack_from("<H", data, 22)[0]
        sample_rate = struct.unpack_from("<I", data, 24)[0]
        byte_rate = struct.unpack_from("<I", data, 28)[0]
        bits = struct.unpack_from("<H", data, 34)[0]
        duration = (len(data) - 44) / byte_rate if byte_rate else 0.0
        return {
            "format": "wav",
            "probe_ok": True,
            "duration_seconds": round(duration, 2),
            "bitrate_kbps": int(byte_rate * 8 / 1000) if byte_rate else 0,
            "sample_rate_hz": sample_rate,
            "channels": {1: "mono", 2: "stereo"}.get(channel, f"{channel} kênh"),
            "bit_depth": bits,
        }
    except (struct.error, IndexError, ValueError) as exc:
        return {"format": "wav", "probe_ok": False, "probe_note": f"Lỗi đọc header WAV: {exc}"}


def classify_recording_profile(meta: Dict[str, Any]) -> str:
    """Suy ra hồ sơ bản ghi từ siêu dữ liệu (chỉ là gợi ý, không phải bằng chứng)."""
    if not meta.get("probe_ok"):
        return ""
    rate = int(meta.get("sample_rate_hz") or 0)
    channels = str(meta.get("channels") or "")
    duration = float(meta.get("duration_seconds") or 0.0)
    if rate == 8000 and "mono" in channels:
        return "Ghi âm cuộc gọi qua mạng băng rộng (8 kHz mono) - dấu hiệu bản ghi cuộc thoại."
    if rate == 16000 and "mono" in channels:
        return "Ghi âm thoại VoIP (16 kHz mono) - dấu hiệu bản ghi cuộc gọi internet."
    if rate >= 44100 and "stereo" in channels:
        return "Bản ghi chất lượng cao (stereo 44.1 kHz trở lên) - giống thu âm chương trình hơn là ghi âm cuộc gọi."
    if duration and duration < 8:
        return "Bản ghi rất ngắn (dưới 8 giây) - giống tin nhắn thoại/robocall hơn là cuộc thoại."
    if duration and duration > 300:
        return "Bản ghi dài hơn 5 phút - phù hợp với cuộc gọi hỗ trợ hoặc thuyết phục dài."
    if rate:
        return "Thông số giọng nói thông thường, không có dấu hiệu bản ghi đặc biệt."
    return ""


def probe_audio(data: bytes, filename: str) -> Dict[str, Any]:
    """Trả về siêu dữ liệu tệp âm thanh, không bao giờ ném exception."""
    result: Dict[str, Any] = {
        "filename": filename,
        "size_bytes": len(data),
        "format": "unknown",
        "duration_seconds": 0.0,
        "bitrate_kbps": 0,
        "sample_rate_hz": 0,
        "channels": "",
        "probe_ok": False,
        "probe_note": "",
        "recording_profile": "",
    }
    if not data:
        result["probe_note"] = "Tệp rỗng."
        return result
    header = data[:16]
    detected = _detect_format(header)
    try:
        if detected == "mp3":
            parsed = _probe_mp3(data)
        elif detected == "wav":
            parsed = _probe_wav(data)
        else:
            parsed = {
                "format": detected,
                "probe_ok": False,
                "probe_note": "Định dạng này được tải lên nhưng chưa hỗ trợ đọc siêu dữ liệu chi tiết.",
            }
    except Exception as exc:  # fail-safe: không bao giờ làm sập luồng
        parsed = {
            "format": detected,
            "probe_ok": False,
            "probe_note": f"Lỗi đọc siêu dữ liệu: {exc}"[:160],
        }
    result.update(parsed)
    result["recording_profile"] = classify_recording_profile(result)
    return result
