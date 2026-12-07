import asyncio
from fastapi import APIRouter, HTTPException
from starlette.concurrency import run_in_threadpool
from database.db import save_inspection
from database.models import InspectionResult, URLRequest
from services.osint_service import inspect_url as run_osint
from services.scorer import score_result

router = APIRouter(tags=["inspection"])

@router.post("/inspect/url", response_model=InspectionResult)
async def inspect_url(body: URLRequest):
    try:
        result = await asyncio.wait_for(run_in_threadpool(run_osint, body.url), timeout=12)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except asyncio.TimeoutError as exc:
        raise HTTPException(status_code=504, detail="OSINT vượt thời hạn 12 giây; thử lại sau.") from exc
    scored = score_result("url", result["metrics"], result["flags"], result["evidence"])
    record_id = save_inspection(scored)
    scored["inspection_id"] = record_id
    return scored
