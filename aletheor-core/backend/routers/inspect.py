"""
### File: backend/routers/inspect.py
ALETHEOR AI - DOM Inspection Endpoint & Multi-Vector Pipeline Coordinator
POST /api/v1/inspect/dom
Integrates:
1. Deep DOM Forensics & Self-Consistency Exemption
2. Hard Category Veto for Gambling (Tier 1 & Tier 2 + Odds Patterns)
3. Brand Safety Matcher & Form Leak Tracker
4. Mathematical Domain Typosquatting / Homoglyph Forensics
5. Visual Identity & Favicon MurmurHash3 Signature Matching
6. Multilingual Semantic Intent Classification (Phishing, Gambling, Ponzi)
7. Global Threat Intelligence Bloom Filter / Hash-Prefix Feeds
8. Network Infrastructure & Disposable TLD / Dyndns Forensics
9. Explainable AI (XAI) Synthesis & Category Cap Enforcer
"""

from typing import List, Optional, Dict, Any
from urllib.parse import urlparse
from fastapi import APIRouter, status
from pydantic import BaseModel, Field

from services.dom_forensics import DOMForensics
from services.gambling_detector import GamblingDetector
from services.brand_matcher import BrandMatcher
from services.form_analyzer import FormAnalyzer
from services.ml_classifier import MLClassifier
from services.xai_explainer import XAIExplainer
from services.domain_similarity import DomainSimilarityAnalyzer
from services.favicon_matcher import FaviconMatcher
from services.semantic_intent import SemanticIntentClassifier
from services.threat_intelligence import ThreatIntelligence
from services.network_forensics import NetworkForensics
from services.edu_whitelist import EducationDomainClassifier
from services.gov_whitelist import GovernmentDomainClassifier
from services.trusted_platforms import TrustedPlatformClassifier
from services.tranco_whitelist import TrancoWhitelist
from services.inspection_cache import inspection_cache

from config import BLACKLIST_DOMAINS

router = APIRouter(prefix="/api/v1/inspect", tags=["Inspection"])

# Singletons for thread-safe high-performance evaluation across requests
dom_forensics = DOMForensics()
gambling_detector = GamblingDetector()
brand_matcher = BrandMatcher()
form_analyzer = FormAnalyzer()
ml_classifier = MLClassifier()
xai_explainer = XAIExplainer()
domain_similarity = DomainSimilarityAnalyzer()
favicon_matcher = FaviconMatcher()
semantic_intent = SemanticIntentClassifier()
threat_intelligence = ThreatIntelligence()
network_forensics = NetworkForensics()
edu_classifier = EducationDomainClassifier()
gov_classifier = GovernmentDomainClassifier()
trusted_platforms = TrustedPlatformClassifier()
tranco_whitelist = TrancoWhitelist()


# ------------------------------------------------------------------------------
# Request & Response Pydantic Schemas
# ------------------------------------------------------------------------------
class FormDestination(BaseModel):
    action: Optional[str] = Field(default="", description="Form destination action URL or relative path")
    method: Optional[str] = Field(default="GET", description="HTTP submit method (GET, POST)")
    has_password: Optional[bool] = Field(default=False, description="Form contains password field")


class FormItem(BaseModel):
    action: Optional[str] = Field(default="", description="Form destination URL or path")
    method: Optional[str] = Field(default="GET", description="HTTP submit method")
    has_password: bool = Field(default=False, description="Presence of password input")
    has_otp: bool = Field(default=False, description="Presence of OTP/PIN input")
    sensitive_fields: List[str] = Field(default_factory=list, description="Names of sensitive attributes")


class DomInspectionRequest(BaseModel):
    url: str = Field(..., description="Full current page URL")
    hostname: Optional[str] = Field(default="", description="window.location.hostname")
    pathname: Optional[str] = Field(default="", description="window.location.pathname")
    protocol: Optional[str] = Field(default="https:", description="Protocol scheme (http:, https:)")
    title: Optional[str] = Field(default="", description="Page title from document.title")

    # Canonical & OpenGraph Forensics
    canonical_url: Optional[str] = Field(default="", description="href from link[rel='canonical']")
    og_url: Optional[str] = Field(default="", description="content from meta[property='og:url']")
    og_site_name: Optional[str] = Field(default="", description="content from meta[property='og:site_name']")
    copyright_text: Optional[str] = Field(default="", description="Regex parsed footer copyright organization")
    favicon_url: Optional[str] = Field(default="", description="URL of page favicon")
    favicon_hash: Optional[int] = Field(default=None, description="Shodan mmh3 hash of favicon")

    # Network & Infrastructure Forensics
    estimated_domain_age_days: Optional[int] = Field(default=None, description="Age of domain in days if known")
    ssl_issuer: Optional[str] = Field(default="", description="SSL/TLS certificate issuer")

    # Form Forensics
    has_password_field: Optional[bool] = Field(default=False, description="True if input[type='password'] present")
    has_otp_field: Optional[bool] = Field(default=False, description="True if OTP/PIN/TAC input present")
    form_destinations: Optional[List[FormDestination]] = Field(default_factory=list, description="Action and methods of forms")
    has_insecure_form: Optional[bool] = Field(default=False, description="Password form using GET or cleartext HTTP")
    has_formless_password: Optional[bool] = Field(default=False, description="Password input not inside a form tag")

    # Topology
    total_links: Optional[int] = Field(default=0, description="Total anchor tags on page")
    null_links_ratio: Optional[float] = Field(default=0.0, description="Ratio of empty, #, or void links")
    external_asset_ratio: Optional[float] = Field(default=0.0, description="Ratio of non-CDN external assets")
    external_asset_domains: Optional[List[str]] = Field(default_factory=list, description="List of external asset root domains")

    # Evasion & Runtime Security
    cloned_signature: Optional[bool] = Field(default=False, description="HTTrack / Mirrored from signature in first 3000 chars")
    data_sink_detected: Optional[bool] = Field(default=False, description="Exfiltration webhook in action or inline script")
    bitb_detected: Optional[bool] = Field(default=False, description="Browser-in-the-Browser fake address bar")
    text_word_count: Optional[int] = Field(default=0, description="Total visible word count")
    has_anti_inspect: Optional[bool] = Field(default=False, description="F12 or right-click context menu blocking")

    # Gambling & Semantic Content Sample
    gambling_text_sample: Optional[str] = Field(default="", description="Visible text and img alt up to 3000 chars")

    # Legacy Backward-Compatibility Fields
    forms: Optional[List[FormItem]] = Field(default_factory=list, description="Legacy form metadata")
    external_links_ratio: Optional[float] = Field(default=0.0, description="Legacy link ratio")
    dead_links_ratio: Optional[float] = Field(default=0.0, description="Legacy dead link ratio")
    text_snippet: Optional[str] = Field(default="", description="Legacy first 500 characters of text")


class ReasonItem(BaseModel):
    badge: str
    detail: str


class DomInspectionResponse(BaseModel):
    verdict: str
    trust_score: int
    threat_type: str
    reasons: List[ReasonItem]
    recommended_action: str
    ml_attributions: Optional[List[Dict[str, Any]]] = Field(default_factory=list, description="Detailed ML feature attributions & methods")


# ------------------------------------------------------------------------------
# Route Implementation
# ------------------------------------------------------------------------------
@router.post(
    "/dom",
    response_model=DomInspectionResponse,
    status_code=status.HTTP_200_OK,
    summary="Inspect DOM metadata with Multi-Vector Forensics Pipeline"
)
async def inspect_dom(payload: DomInspectionRequest) -> DomInspectionResponse:
    """
    Executes the multi-vector forensics pipeline:
    1. Threat Intelligence Lookup (0ms local Bloom Filter)
    2. Deep DOM Forensics (Self-Consistency Exemption & Critical Evidence Tracking)
    3. Mathematical Domain Similarity (Jaro-Winkler / Levenshtein / Homoglyphs)
    4. Favicon Visual Forensics (MurmurHash3 / Parasitic Icon Hotlink)
    5. Form Credential Leak Tracker
    6. Multilingual Semantic Intent Classification (Phishing, Gambling, Ponzi)
    7. Hard Category Veto for Gambling & Sportsbook Odds Patterns
    8. Network Infrastructure & Disposable TLD Forensics
    9. ML Behavioral Classifier
    10. XAI Synthesis & Category Cap Enforcer
    """
    try:
        telemetry = payload.model_dump()
        url = payload.url.strip()
        title = (payload.title or "").strip()
        text_sample = (payload.gambling_text_sample or payload.text_snippet or "")[:3000].strip()

        # ---------------------------------------------------------------------
        # STEP -2: HARD DOMAIN BLACKLIST (absolute block, bypasses all layers)
        # Any hostname containing a blacklisted substring is blocked instantly.
        black_host = ""
        try:
            black_host = (urlparse(url).netloc or "").split(":")[0].strip().lower()
        except Exception:
            black_host = ""
        for bad in BLACKLIST_DOMAINS:
            if bad and bad in black_host:
                return DomInspectionResponse(
                    verdict="DANGER",
                    trust_score=5,
                    threat_type="HARD_DOMAIN_BLACKLIST",
                    reasons=[ReasonItem(
                        badge="HARD_DOMAIN_BLACKLIST",
                        detail=(
                            f"Tên miền '{black_host}' nằm trong danh sách đen cấm truy cập tuyệt đối "
                            f"(chứa cụm '{bad}'). Hệ thống Aletheor AI chặn hoàn toàn truy cập."
                        )
                    )],
                    recommended_action=(
                        "RỜI KHỎI TRANG NGAY LẬP TỨC. Tên miền này bị cấm truy cập theo quy định bảo mật của hệ thống."
                    )
                )

        # ---------------------------------------------------------------------
        # STEP -1: CACHE LOOKUP (Fast-Path for repeated inspections)
        # Returns cached result instantly for recently inspected URLs.
        # ---------------------------------------------------------------------
        cached_result = inspection_cache.get(url)
        if cached_result:
            return DomInspectionResponse(**cached_result)

        # ---------------------------------------------------------------------
        # STEP 0: TRUSTED PLATFORM & EDUCATIONAL DOMAIN EXEMPTION
        # Short-circuits the ENTIRE inspection pipeline. No forensic, brand,
        # gambling, semantic, machine-learning or threat-intelligence layer runs.
        # ---------------------------------------------------------------------
        trusted_result = trusted_platforms.classify(url)
        if trusted_result.get("is_trusted"):
            response = DomInspectionResponse(
                verdict="SAFE",
                trust_score=95,
                threat_type="NONE",
                reasons=[ReasonItem(
                    badge=trusted_result.get("badge", "TRUSTED_PLATFORM_EXEMPTION"),
                    detail=trusted_result.get("detail", "Tên miền nền tảng tin cậy được miễn trừ tự động.")
                )],
                recommended_action=(
                    "Trang web thuộc nền tảng tin cậy đã được phê duyệt. "
                    "Hệ thống Aletheor AI tự động miễn trừ toàn diện việc kiểm tra cho nhóm tên miền này."
                )
            )
            # Cache the fast-path result
            inspection_cache.set(url, response.model_dump())
            return response

        gov_result = gov_classifier.classify(url)
        if gov_result.get("is_government"):
            response = DomInspectionResponse(
                verdict="SAFE",
                trust_score=95,
                threat_type="NONE",
                reasons=[ReasonItem(
                    badge=gov_result.get("badge", "GOVERNMENT_PORTAL_EXEMPTION"),
                    detail=gov_result.get("detail", "Tên miền thuộc chính phủ chính thức được miễn trừ tự động.")
                )],
                recommended_action=(
                    "Trang web thuộc cơ quan chính phủ được ủy quyền. Hệ thống Aletheor AI tự động miễn trừ "
                    "toàn diện việc kiểm tra cho nhóm tên miền này."
                )
            )
            inspection_cache.set(url, response.model_dump())
            return response

        edu_result = edu_classifier.classify(url)
        if edu_result.get("is_educational"):
            response = DomInspectionResponse(
                verdict="SAFE",
                trust_score=95,
                threat_type="NONE",
                reasons=[ReasonItem(
                    badge=edu_result.get("badge", "EDUCATIONAL_INSTITUTION_EXEMPTION"),
                    detail=edu_result.get("detail", "Tên miền thuộc không gian giáo dục được miễn trừ tự động.")
                )],
                recommended_action=(
                    "Trang web thuộc hạ tầng giáo dục hợp pháp. Hệ thống Aletheor AI tự động miễn trừ "
                    "toàn diện việc kiểm tra cho nhóm tên miền này."
                )
            )
            inspection_cache.set(url, response.model_dump())
            return response

        # Check Global Threat Intelligence first before Tranco Whitelist
        threat_intel_result = threat_intelligence.check(url)

        # Global Top 100 Million Whitelist (Hybrid Tiered KSN Fast-Pass)
        # Chỉ những trang hoàn toàn sạch cờ bạc & mã độc mới được xét duyệt Fast-Pass:
        if not threat_intel_result.get("is_threat"):
            # ---------------------------------------------------------------------
            # PASS 1: KASPERSKY-GRADE PRE-GATE GAMBLING FILTER (Lọc cờ bạc kỹ lần 1)
            # Kiểm tra kỹ lưỡng các tiêu chí cờ bạc/nhà cái trước khi cấp Fast-Pass 100M.
            # Nếu phát hiện dấu hiệu cờ bạc/tài xỉu, TƯỚC QUYỀN Fast-Pass,
            # buộc trang phải đi vào luồng phân tích chuyên sâu (Deep Pipeline).
            # ---------------------------------------------------------------------
            pre_gambling_result = gambling_detector.detect(
                text_sample=text_sample,
                title=title,
                url=url
            )
            pre_semantic_result = semantic_intent.classify(text_sample=text_sample, title=title, url=url)

            is_gambling_threat = (
                pre_gambling_result.get("is_gambling", False) or
                pre_semantic_result.get("primary_intent") == "ONLINE_GAMBLING_CASINO"
            )

            # Chỉ cấp Fast-Pass Top 100M cho các trang hoàn toàn KHÔNG vi phạm cờ bạc:
            if not is_gambling_threat:
                tranco_result = tranco_whitelist.classify(url)
                if tranco_result.get("is_top_whitelist") or tranco_result.get("is_top_100m") or tranco_result.get("is_top_10m") or tranco_result.get("is_top_100k"):
                    response = DomInspectionResponse(
                        verdict="SAFE",
                        trust_score=95,
                        threat_type="NONE",
                        reasons=[ReasonItem(
                            badge=tranco_result.get("badge", "TOP_100M_GLOBAL_WHITELIST"),
                            detail=tranco_result.get("detail", "Tên miền nằm trong bảng xếp hạng Top 100.000.000 uy tín toàn cầu.")
                        )],
                        recommended_action=(
                            "Trang web thuộc Top 100.000.000 tên miền phổ biến toàn cầu đã được kiểm chứng an toàn. "
                            "Hệ thống Aletheor AI tự động áp dụng cơ chế Fast-Pass để bảo đảm trải nghiệm duyệt web mượt mà."
                        )
                    )
                    inspection_cache.set(url, response.model_dump())
                    return response

        # Step 2: Integrated Deep DOM Forensics
        dom_result = dom_forensics.analyze(telemetry)

        # Step 3: Mathematical Domain Similarity (Typosquatting & Homoglyphs)
        domain_similarity_result = domain_similarity.analyze(url)

        # Step 4: Favicon Visual Forensics
        if payload.favicon_hash is not None:
            favicon_result = favicon_matcher.evaluate_hash(payload.favicon_hash, url)
        elif payload.favicon_url:
            favicon_result = favicon_matcher.evaluate_icon_url(payload.favicon_url, url)
        else:
            favicon_result = {"is_visual_spoofing": False, "penalty": 0, "findings": []}

        # Step 5: Form Analyzer (Credential harvesting analysis)
        forms_data = [f.model_dump() for f in (payload.forms or [])]
        if not forms_data and payload.form_destinations:
            forms_data = [
                {
                    "action": fd.action,
                    "method": fd.method,
                    "has_password": fd.has_password,
                    "has_otp": payload.has_otp_field,
                    "sensitive_fields": ["password_input"] if fd.has_password else []
                }
                for fd in payload.form_destinations
            ]
        form_result = form_analyzer.analyze_forms(url, forms_data)
        has_sensitive_fields = payload.has_password_field or payload.has_otp_field or form_result.get("has_sensitive_fields", False)

        # Step 6: Multilingual Semantic Intent Engine
        semantic_result = semantic_intent.classify(text_sample=text_sample, title=title, url=url)

        # Step 7: Hard Category Veto for Gambling & Odds Mechanics
        gambling_result = gambling_detector.detect(
            text_sample=text_sample,
            title=title,
            url=url
        )

        # Step 8: Brand Safety Matcher (Traditional Reference Checks) - MOVED EARLIER for network forensics
        brand_result = brand_matcher.inspect(
            url=url,
            title=title,
            text_snippet=text_sample[:500],
            has_sensitive_fields=has_sensitive_fields,
            form_findings=form_result.get("findings", [])
        )

        # Step 9: Network Infrastructure & Disposable TLD Forensics
        # Determine if domain is institutional (bank, government, fintech)
        is_institutional = (
            brand_result.get("is_impersonation", False) or
            trusted_platforms.is_trusted(url) or
            edu_classifier.is_educational(url) or
            gov_classifier.is_government(url)
        )
        network_result = network_forensics.analyze(
            url=url,
            has_sensitive_fields=has_sensitive_fields,
            estimated_domain_age_days=payload.estimated_domain_age_days,
            ssl_issuer=payload.ssl_issuer,
            is_institutional_domain=is_institutional
        )

        # Step 10: ML Behavioral Predictor (18-Feature Ensemble Model)
        external_ratio = max(0.0, min(1.0, payload.external_asset_ratio or payload.external_links_ratio or 0.0))
        dead_ratio = max(0.0, min(1.0, payload.null_links_ratio or payload.dead_links_ratio or 0.0))
        ml_result = ml_classifier.predict(
            url=url,
            title=title,
            text_snippet=text_sample[:500],
            external_links_ratio=external_ratio,
            dead_links_ratio=dead_ratio,
            has_sensitive_fields=has_sensitive_fields,
            num_forms=len(forms_data),
            has_formless_password=bool(payload.has_formless_password),
            insecure_form_ratio=1.0 if payload.has_insecure_form else 0.0,
            text_word_count=int(payload.text_word_count or 0),
            gambling_score=float(len(gambling_result.get("matched_tier1", [])) * 2 + len(gambling_result.get("matched_tier2", []))),
            ponzi_score=float(semantic_result.get("scores", {}).get("PONZI_FINANCIAL_FRAUD", 0.0) * 10.0),
            ssl_issuer=payload.ssl_issuer,
            estimated_domain_age_days=payload.estimated_domain_age_days
        )

        # Step 11: Explainable AI Decision Engine with Category Caps
        report = xai_explainer.synthesize(
            dom_result=dom_result,
            gambling_result=gambling_result,
            brand_result=brand_result,
            form_result=form_result,
            ml_result=ml_result,
            domain_similarity_result=domain_similarity_result,
            favicon_result=favicon_result,
            semantic_result=semantic_result,
            threat_intel_result=threat_intel_result,
            network_result=network_result
        )

        response = DomInspectionResponse(
            **report,
            ml_attributions=ml_result.get("attributions", [])
        )
        # Cache the full inspection result
        inspection_cache.set(url, response.model_dump())
        return response

    except Exception as exc:
        # Fail-Safe Emergency Guard: Zero 500 errors
        return DomInspectionResponse(
            verdict="WARNING",
            trust_score=50,
            threat_type="ANALYSIS_EXCEPTION_FALLBACK",
            reasons=[
                ReasonItem(
                    badge="FAIL_SAFE_TRIGGERED",
                    detail=f"Quá trình phân tích gặp độ trễ hoặc định dạng bất thường: {str(exc)[:100]}. Áp dụng cơ chế an toàn dự phòng."
                )
            ],
            recommended_action="Thận trọng khi thực hiện giao dịch hoặc cung cấp thông tin tài khoản trên trang web này."
        )
