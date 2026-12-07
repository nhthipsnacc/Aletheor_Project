from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env")
except ImportError:
    pass

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from database.db import init_db
from routers import inspect_url, inspect_text, inspect_qr, inspect_audio, samples
from middleware import RequestBodyLimitMiddleware

app = FastAPI(
    title="Aletheor AI",
    description="Nền tảng thẩm định rủi ro số đa phương thức, có giải thích bằng chứng (XAI).",
    version="1.1.0",
)
_MAX_MULTIPART_BODY = 12 * 1024 * 1024 + 64 * 1024  # hard upload cap plus bounded multipart envelope
app.add_middleware(RequestBodyLimitMiddleware, path_limits={
    "/api/v1/inspect/qr": _MAX_MULTIPART_BODY,
    "/api/v1/inspect/audio": _MAX_MULTIPART_BODY,
    "/api/v1/inspect/audio/stream": _MAX_MULTIPART_BODY,
})
origins = [item.strip() for item in os.getenv("CORS_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if item.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
app.include_router(inspect_url.router, prefix="/api/v1")
app.include_router(inspect_text.router, prefix="/api/v1")
app.include_router(inspect_qr.router, prefix="/api/v1")
app.include_router(inspect_audio.router, prefix="/api/v1")
app.include_router(samples.router, prefix="/api/v1")

@app.on_event("startup")
def startup() -> None:
    init_db()

@app.get("/", include_in_schema=False)
def home():
    return {"name": "Aletheor AI", "docs": "/docs", "testbench": "/testbench", "status": "ready"}

@app.get("/testbench", include_in_schema=False)
def testbench():
    return FileResponse(BASE_DIR / "static" / "testbench.html")

@app.get("/health", tags=["system"])
def health():
    return {"status": "ok", "service": "aletheor-core"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=False)
