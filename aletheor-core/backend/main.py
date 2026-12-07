"""
### File: backend/main.py
ALETHEOR AI - Phase 1 Core Backend Engine
FastAPI Entry point, CORS configuration, and Inspection Pipeline Routing.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from routers.inspect import router as inspect_router

app = FastAPI(
    title="Aletheor AI - Core Security Engine",
    description="Real-time hybrid phishing detection & DOM inspection pipeline for Chrome Extension client.",
    version="1.0.0"
)

# Configure permissive CORS to allow background workers and content scripts from Chrome Extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register API routers
app.include_router(inspect_router)


@app.get("/", tags=["Health"])
async def root():
    return {
        "project": "ALETHEOR AI",
        "phase": "Phase 1 - Production Core",
        "status": "OPERATIONAL",
        "client": "Chrome Extension (Manifest V3)",
        "docs_url": "/docs"
    }


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "engine": "Hybrid Pipeline (Brand Matcher + Form Analyzer + ML Classifier + XAI Explainer)",
        "memory_safety": "CPU-only, low-memory footprint"
    }


if __name__ == "__main__":
    import uvicorn
    # Listen on port 8000 for standard local extension integration
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
