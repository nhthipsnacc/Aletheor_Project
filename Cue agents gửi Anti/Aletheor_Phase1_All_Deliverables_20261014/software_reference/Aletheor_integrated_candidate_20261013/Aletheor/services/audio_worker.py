"""Isolated audio worker. Parent process owns timeout, kill, and temporary-file cleanup."""
from __future__ import annotations
import json
import sys
from services.audio_service import AudioValidationError, transcribe_audio_segments

MAX_SEGMENTS = 500
MAX_TRANSCRIPT_CHARS = 20_000
AUDIO_WORKER_CPU_SECONDS = 250  # parent process enforces the tighter wall-clock deadline
AUDIO_WORKER_ADDRESS_SPACE_BYTES = 4 * 1024 * 1024 * 1024


def main() -> int:
    if len(sys.argv) != 2:
        return 2
    segments = 0
    char_count = 0
    try:
        from services.worker_limits import apply_worker_limits
        limits = apply_worker_limits(AUDIO_WORKER_CPU_SECONDS, AUDIO_WORKER_ADDRESS_SPACE_BYTES)
        print(json.dumps({"event": "worker_limits", "limits": limits}, ensure_ascii=False), flush=True)
        for event in transcribe_audio_segments(sys.argv[1]):
            if event["event"] == "segment":
                if segments >= MAX_SEGMENTS or char_count >= MAX_TRANSCRIPT_CHARS:
                    print(json.dumps({"event": "truncated", "detail": "Đã đạt giới hạn transcript nội bộ."}, ensure_ascii=False), flush=True)
                    break
                text = event.get("text", "")
                remaining = MAX_TRANSCRIPT_CHARS - char_count
                if len(text) > remaining:
                    event["text"] = text[:remaining]
                    event["truncated"] = True
                char_count += len(event.get("text", ""))
                segments += 1
            print(json.dumps(event, ensure_ascii=False), flush=True)
        return 0
    except AudioValidationError as exc:
        print(json.dumps({"event": "error", "code": exc.code, "status_code": exc.status_code,
                          "detail": str(exc)}, ensure_ascii=False), flush=True)
        return 3
    except RuntimeError as exc:
        print(json.dumps({"event": "error", "code": "model_unavailable", "status_code": 503,
                          "detail": str(exc)}, ensure_ascii=False), flush=True)
        return 4
    except Exception:
        # Do not emit exception text, paths, transcripts, or environment details to stderr/stdout.
        print(json.dumps({"event": "error", "code": "processing_error", "status_code": 500,
                          "detail": "Lỗi xử lý audio; không có nội dung hoặc đường dẫn tệp nào được ghi log."}, ensure_ascii=False), flush=True)
        return 5


if __name__ == "__main__":
    raise SystemExit(main())
