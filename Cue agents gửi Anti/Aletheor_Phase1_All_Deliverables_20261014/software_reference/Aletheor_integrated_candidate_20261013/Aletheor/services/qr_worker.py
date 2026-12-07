"""Single-job QR decoder child process; parent owns its timeout and cleanup."""
from __future__ import annotations

import json
import sys

QR_CPU_SECONDS = 10
QR_ADDRESS_SPACE_BYTES = 1536 * 1024 * 1024


def main() -> int:
    limits = None
    try:
        from services.worker_limits import apply_worker_limits
        limits = apply_worker_limits(QR_CPU_SECONDS, QR_ADDRESS_SPACE_BYTES)
        from services.cv_service import inspect_qr_image

        if len(sys.argv) != 2:
            raise ValueError("Thiếu đường dẫn ảnh QR tạm.")
        with open(sys.argv[1], "rb") as source:
            data = source.read(12 * 1024 * 1024 + 1)
        if len(data) > 12 * 1024 * 1024:
            raise ValueError("Ảnh vượt giới hạn 12 MB.")
        result = inspect_qr_image(data)
        print(json.dumps({"ok": True, "result": result, "resource_limits": limits}, ensure_ascii=False), flush=True)
        return 0
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc), "resource_limits": limits}, ensure_ascii=False), flush=True)
        return 2
    except Exception:
        # Do not emit payloads, file paths, or dependency exception details.
        print(json.dumps({"ok": False, "error": "Không thể giải mã QR trong worker cô lập.",
                          "resource_limits": limits}, ensure_ascii=False), flush=True)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
