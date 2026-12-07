from __future__ import annotations
import os
import threading
import wave
from pathlib import Path

_model = None
_model_lock = threading.Lock()
AUDIO_MAX_SECONDS = 120
AUDIO_MIN_SAMPLE_RATE = 8_000
AUDIO_MAX_SAMPLE_RATE = 48_000
AUDIO_MAX_CHANNELS = 2
AUDIO_MAX_SAMPLES = 5_760_000  # total scalar samples, including all channels
CODECS_BY_SUFFIX = {
    ".mp3": {"mp3"},
    ".wav": {"pcm_u8", "pcm_s16le", "pcm_s24le", "pcm_s32le"},
    ".m4a": {"aac", "alac"},
    ".ogg": {"vorbis", "opus", "flac"},
    ".flac": {"flac"},
    ".webm": {"opus", "vorbis"},
}


class AudioValidationError(ValueError):
    def __init__(self, detail: str, code: str = "invalid_audio", status_code: int = 422):
        super().__init__(detail)
        self.code = code
        self.status_code = status_code


def _validate_sample_format(rate: int, channels: int) -> None:
    if channels not in {1, 2}:
        raise AudioValidationError("Audio phải mono hoặc stereo (tối đa 2 kênh).", "unsupported_format", 415)
    if not AUDIO_MIN_SAMPLE_RATE <= rate <= AUDIO_MAX_SAMPLE_RATE:
        raise AudioValidationError("Sample rate phải nằm trong khoảng 8–48 kHz.", "unsupported_format", 415)


def _stream_channels(stream) -> int:
    codec = stream.codec_context
    layout = getattr(codec, "layout", None)
    channels = getattr(layout, "nb_channels", None) if layout is not None else None
    if channels is None:
        channels = getattr(codec, "channels", None)
    try:
        return int(channels)
    except (TypeError, ValueError):
        return 0


def max_audio_seconds() -> int:
    try:
        configured = int(os.getenv("MAX_AUDIO_DURATION_SECONDS", str(AUDIO_MAX_SECONDS)))
    except ValueError:
        configured = AUDIO_MAX_SECONDS
    return max(1, min(configured, AUDIO_MAX_SECONDS))


def _inspect_wav(path: Path) -> dict:
    sample_codecs = {1: "pcm_u8", 2: "pcm_s16le", 3: "pcm_s24le", 4: "pcm_s32le"}
    try:
        with wave.open(str(path), "rb") as stream:
            if stream.getcomptype() != "NONE":
                raise AudioValidationError("Chỉ hỗ trợ WAV PCM không nén.", "unsupported_codec", 415)
            channels = stream.getnchannels()
            rate = stream.getframerate()
            _validate_sample_format(rate, channels)
            codec = sample_codecs.get(stream.getsampwidth())
            if codec not in CODECS_BY_SUFFIX[".wav"]:
                raise AudioValidationError("Độ rộng mẫu WAV không được hỗ trợ.", "unsupported_codec", 415)
            declared_frames = stream.getnframes()
            if declared_frames <= 0 or declared_frames * channels > AUDIO_MAX_SAMPLES:
                raise AudioValidationError("Audio vượt giới hạn 5.76 triệu mẫu.", "audio_too_long", 413)
            duration = declared_frames / rate
            frame_bytes = stream.getsampwidth() * channels
            actual_frames = 0
            while True:
                chunk = stream.readframes(65_536)
                if not chunk:
                    break
                if len(chunk) % frame_bytes:
                    raise AudioValidationError("Dữ liệu WAV PCM bị cắt giữa các mẫu.")
                actual_frames += len(chunk) // frame_bytes
                if actual_frames * channels > AUDIO_MAX_SAMPLES:
                    raise AudioValidationError("Audio vượt giới hạn 5.76 triệu mẫu.", "audio_too_long", 413)
            if actual_frames != declared_frames:
                raise AudioValidationError("Số mẫu WAV thực tế không khớp header.")
    except AudioValidationError:
        raise
    except (wave.Error, EOFError, OSError) as exc:
        raise AudioValidationError("Header WAV không hợp lệ hoặc không đầy đủ.") from exc
    return {"codec": codec, "duration_seconds": duration, "sample_rate": rate,
            "channels": channels, "sample_count": actual_frames * channels, "has_video": False}


def inspect_audio_file(path: str | Path) -> dict:
    """Inspect container metadata only; reject unknown formats/codecs before loading Whisper."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix not in CODECS_BY_SUFFIX:
        raise AudioValidationError("Định dạng audio không được hỗ trợ.", "unsupported_format", 415)
    if suffix == ".wav":
        info = _inspect_wav(path)
    else:
        try:
            import av
        except ImportError as exc:
            raise RuntimeError("Không có PyAV để xác thực codec/thời lượng; chưa chạy Whisper.") from exc
        try:
            with av.open(str(path), mode="r") as container:
                audio_streams = [stream for stream in container.streams if stream.type == "audio"]
                has_video = any(stream.type == "video" for stream in container.streams)
                if len(audio_streams) != 1 or has_video:
                    raise AudioValidationError("Tệp phải chỉ chứa đúng một audio stream và không có video/frame.")
                stream = audio_streams[0]
                codec = str(stream.codec_context.name or "").lower()
                if codec not in CODECS_BY_SUFFIX[suffix]:
                    raise AudioValidationError("Codec audio không nằm trong allowlist cho định dạng này.", "unsupported_codec", 415)
                rate = int(getattr(stream.codec_context, "sample_rate", 0) or getattr(stream, "rate", 0) or 0)
                channels = _stream_channels(stream)
                _validate_sample_format(rate, channels)
                duration = None
                if container.duration is not None:
                    duration = float(container.duration / av.time_base)
                elif stream.duration is not None and stream.time_base is not None:
                    duration = float(stream.duration * stream.time_base)
                if duration is None:
                    raise AudioValidationError("Không xác định được thời lượng audio; đã từ chối xử lý.")
                maximum = max_audio_seconds()
                if duration <= 0:
                    raise AudioValidationError("Thời lượng audio không hợp lệ hoặc bằng 0.")
                if duration > maximum:
                    raise AudioValidationError(f"Audio dài hơn giới hạn {maximum} giây.", "audio_too_long", 413)
                if duration * rate * channels > AUDIO_MAX_SAMPLES:
                    raise AudioValidationError("Audio vượt giới hạn 5.76 triệu mẫu.", "audio_too_long", 413)

                sample_count = 0
                decoded_duration = 0.0
                for frame in container.decode(stream):
                    frame_rate = int(getattr(frame, "sample_rate", 0) or rate)
                    frame_layout = getattr(frame, "layout", None)
                    frame_channels = int(getattr(frame_layout, "nb_channels", 0) or channels)
                    _validate_sample_format(frame_rate, frame_channels)
                    frame_samples = int(getattr(frame, "samples", 0) or 0)
                    if frame_samples <= 0:
                        continue
                    sample_count += frame_samples * frame_channels
                    decoded_duration += frame_samples / frame_rate
                    if sample_count > AUDIO_MAX_SAMPLES:
                        raise AudioValidationError("Audio vượt giới hạn 5.76 triệu mẫu.", "audio_too_long", 413)
                    if decoded_duration > maximum:
                        raise AudioValidationError(f"Audio dài hơn giới hạn {maximum} giây.", "audio_too_long", 413)
                if sample_count <= 0:
                    raise AudioValidationError("Audio không chứa mẫu giải mã được.")
                info = {"codec": codec, "duration_seconds": decoded_duration,
                        "sample_rate": rate, "channels": channels,
                        "sample_count": sample_count, "has_video": False}
        except AudioValidationError:
            raise
        except Exception as exc:
            raise AudioValidationError("Container audio không hợp lệ hoặc không thể đọc an toàn.") from exc
    duration = info["duration_seconds"]
    if duration <= 0:
        raise AudioValidationError("Thời lượng audio không hợp lệ hoặc bằng 0.")
    maximum = max_audio_seconds()
    if duration > maximum:
        raise AudioValidationError(f"Audio dài hơn giới hạn {maximum} giây.", "audio_too_long", 413)
    return {**info, "format": suffix[1:], "max_duration_seconds": maximum,
            "max_sample_count": AUDIO_MAX_SAMPLES}


def _model_name() -> str:
    model_name = os.getenv("AUDIO_MODEL", "tiny").strip().lower()
    if model_name not in {"tiny", "base"}:
        raise RuntimeError("AUDIO_MODEL chỉ được đặt là tiny hoặc base.")
    return model_name


def get_model():
    global _model
    model_name = _model_name()
    try:
        from faster_whisper import WhisperModel
    except ImportError as exc:
        raise RuntimeError("Thiếu faster-whisper. Cài requirements.txt và thử lại.") from exc
    with _model_lock:
        if _model is None:
            _model = WhisperModel(model_name, device="cpu", compute_type="int8",
                                  cpu_threads=max(1, min(4, os.cpu_count() or 2)))
    return _model


def transcribe_audio_segments(path: str | Path):
    """Yield validated metadata and timed segments; duration is checked before model load."""
    audio_info = inspect_audio_file(path)
    model_name = _model_name()
    model = get_model()
    segments_iter, info = model.transcribe(str(path), language=os.getenv("AUDIO_LANGUAGE", "vi"),
                                           beam_size=1, vad_filter=True, condition_on_previous_text=False)
    yield {"event": "meta", "language": getattr(info, "language", "vi"),
           "language_probability": round(float(getattr(info, "language_probability", 0.0)), 3),
           "model": model_name, "device": "cpu", "compute_type": "int8",
           "duration_seconds": round(audio_info["duration_seconds"], 2), "codec": audio_info["codec"]}
    for seg in segments_iter:
        phrase = seg.text.strip()
        if phrase:
            yield {"event": "segment", "start": round(seg.start, 2),
                   "end": round(seg.end, 2), "text": phrase}
    yield {"event": "done"}


def transcribe_audio(path: str | Path) -> dict:
    segments, parts, metadata = [], [], {}
    for item in transcribe_audio_segments(path):
        if item["event"] == "meta":
            metadata = {key: value for key, value in item.items() if key != "event"}
        elif item["event"] == "segment":
            segments.append({key: value for key, value in item.items() if key != "event"})
            parts.append(item["text"])
    return {"transcript": " ".join(parts), "segments": segments, **metadata}
