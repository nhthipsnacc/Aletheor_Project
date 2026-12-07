"""
### File: backend/services/audio_prep.py
ALETHEOR MP3 CHECKER - Audio Pre-processing
Cắt các đoạn im lặng ở đầu/cuối (và giữa) tệp WAV trước khi gửi đi chuyển giọng nói.

Mục tiêu: giảm thời lượng âm thanh gửi lên dịch vụ AI (độ trễ xử lý tỉ lệ với thời lượng)
mà KHÔNG bỏ sót từ nào. Đây là phép cắt "an toàn": chỉ cắt khi tiếng ồn nền nằm dưới ngưỡng
và tổng thời gian bị cắt không vượt quá SILENCE_MAX_TRIM_RATIO.

Định dạng khác (mp3, m4a, ogg...) được giữ nguyên vì cần bộ giải mã để đọc mẫu âm.
"""

import struct
import sys
from array import array
from typing import Any, Dict, List, Optional, Tuple

from config import settings

WINDOW_SECONDS = 0.02
PADDING_SECONDS = 0.20


def _read_wav_chunks(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 44 or data[0:4] != b"RIFF" or data[8:12] != b"WAVE":
        return None
    position = 12
    fmt: Optional[Dict[str, Any]] = None
    data_chunk: Optional[Dict[str, int]] = None
    while position + 8 <= len(data):
        chunk_id = data[position:position + 4]
        chunk_size = struct.unpack_from("<I", data, position + 4)[0]
        body = position + 8
        if chunk_id == b"fmt " and body + 16 <= len(data):
            audio_format, channels, sample_rate, byte_rate, block_align, bits = struct.unpack_from(
                "<HHIIHH", data, body
            )
            fmt = {
                "audio_format": audio_format,
                "channels": channels,
                "sample_rate": sample_rate,
                "byte_rate": byte_rate,
                "block_align": block_align,
                "bits": bits,
            }
        elif chunk_id == b"data":
            data_chunk = {"offset": body, "size": min(chunk_size, len(data) - body)}
        position = body + chunk_size + (chunk_size & 1)
        if fmt and data_chunk:
            break
    if not fmt or not data_chunk:
        return None
    fmt.update(data_chunk)
    return fmt


def _samples_rms(raw: bytes, bits: int) -> List[float]:
    """Trả về RMS chuẩn hoá (0..1) của từng mẫu âm thanh."""
    if bits == 16:
        values = array("h")
        usable = len(raw) - (len(raw) % 2)
        values.frombytes(raw[:usable])
        if sys.byteorder == "big":
            values.byteswap()
        scale = 32768.0
    elif bits == 8:
        values = array("B", raw)
        scale = 128.0
    else:
        return []
    return [abs(value) / scale for value in values]


def _window_rms(raw: bytes, bits: int, window: int, channels: int) -> List[float]:
    samples = _samples_rms(raw, bits)
    if not samples:
        return []
    frame_count = max(1, len(samples) // max(1, channels))
    window_frames = max(1, int(window))
    rms_values: List[float] = []
    for start in range(0, frame_count, window_frames):
        block = samples[start * channels: (start + window_frames) * channels]
        if not block:
            break
        total = 0.0
        for value in block:
            total += value * value
        rms_values.append((total / len(block)) ** 0.5)
    return rms_values


def trim_silence(data: bytes, filename: str) -> Tuple[bytes, Dict[str, Any]]:
    """Trả về (audio_mới, thông tin). Nếu không xử lý được thì trả về nguyên bản."""
    info: Dict[str, Any] = {"trimmed": False, "reason": "", "original_seconds": 0.0, "kept_seconds": 0.0}
    if not settings.TRIM_SILENCE or not data:
        info["reason"] = "Tắt cắt im lặng."
        return data, info

    fmt = _read_wav_chunks(data)
    if not fmt:
        info["reason"] = "Không phải WAV chuẩn - giữ nguyên tệp."
        return data, info
    if fmt.get("audio_format") != 1 or fmt.get("bits") not in (8, 16) or not fmt.get("channels"):
        info["reason"] = "Định dạng WAV không phải PCM 8/16 bit - giữ nguyên tệp."
        return data, info

    channels = int(fmt["channels"])
    bits = int(fmt["bits"])
    rate = int(fmt["sample_rate"]) or 8000
    block_align = max(1, int(fmt.get("block_align") or channels * bits // 8))
    offset = int(fmt["offset"])
    size = int(fmt["size"])
    raw = data[offset: offset + size]
    frame_count = len(raw) // block_align
    if frame_count <= 0:
        info["reason"] = "WAV rỗng."
        return data, info

    info["original_seconds"] = round(frame_count / rate, 2)
    window_frames = max(1, int(rate * WINDOW_SECONDS))
    rms_values = _window_rms(raw, bits, window_frames, channels)
    if not rms_values:
        info["reason"] = "Không đọc được mẫu âm thanh."
        return data, info

    threshold = settings.SILENCE_THRESHOLD
    padding_windows = max(1, int(PADDING_SECONDS / WINDOW_SECONDS))
    keep = [False] * len(rms_values)
    for index, value in enumerate(rms_values):
        if value >= threshold:
            start = max(0, index - padding_windows)
            end = min(len(rms_values), index + padding_windows + 1)
            for pos in range(start, end):
                keep[pos] = True

    kept_windows = sum(1 for item in keep if item)
    if kept_windows == 0:
        info["reason"] = "Toàn bộ tệp dưới ngưỡng tiếng - giữ nguyên để tránh mất nội dung."
        return data, info

    trim_ratio = 1 - (kept_windows / len(rms_values))
    if trim_ratio > settings.SILENCE_MAX_TRIM_RATIO:
        info["reason"] = (
            f"Tỉ lệ im lặng {trim_ratio:.0%} vượt ngưỡng an toàn {settings.SILENCE_MAX_TRIM_RATIO:.0%} "
            "- giữ nguyên tệp."
        )
        return data, info

    # Gom các đoạn liên tiếp được giữ lại
    ranges: List[Tuple[int, int]] = []
    start_index: Optional[int] = None
    for index, item in enumerate(keep):
        if item and start_index is None:
            start_index = index
        elif not item and start_index is not None:
            ranges.append((start_index, index))
            start_index = None
    if start_index is not None:
        ranges.append((start_index, len(keep)))

    kept_frames = sum((end - start) * window_frames for start, end in ranges)
    kept_frames = min(kept_frames, frame_count)
    if kept_frames <= 0:
        info["reason"] = "Không xác định được đoạn giữ lại - giữ nguyên tệp."
        return data, info

    kept_raw = b"".join(
        raw[start * window_frames * block_align: end * window_frames * block_align]
        for start, end in ranges
    )
    new_data = data[:offset] + kept_raw + data[offset + len(raw):]
    info["trimmed"] = True
    info["kept_seconds"] = round(kept_frames / rate, 2)
    info["trim_ratio"] = round(trim_ratio, 3)
    return new_data, info
