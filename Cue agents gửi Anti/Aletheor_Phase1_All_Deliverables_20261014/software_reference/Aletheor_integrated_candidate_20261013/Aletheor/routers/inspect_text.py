from fastapi import APIRouter
from starlette.concurrency import run_in_threadpool
from database.db import save_inspection
from database.models import InspectionResult, TextRequest
from services.nlp_service import analyze_text
from services.scorer import score_result

router = APIRouter(tags=["inspection"])


@router.post("/inspect/text", response_model=InspectionResult)
async def inspect_text(body: TextRequest):
    analysis = await run_in_threadpool(analyze_text, body.text, body.gemini_opt_in)
    scored = score_result("text", analysis["metrics"], analysis["flags"], analysis["evidence"], analysis["summary"])
    scored["inspection_id"] = save_inspection(scored)
    return scored
