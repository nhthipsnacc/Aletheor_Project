"""
### File: backend/config.py
ALETHEOR AI - Core Configuration & Multi-National ASEAN Brand Registry
Incorporates verified 25-brand database from Phase 1 Research Audit:
Vietnam, Malaysia, Singapore, Indonesia, Thailand, Philippines, plus global financial infrastructure.
"""

import re
import json
from pathlib import Path
from typing import Dict, List, Any

# ==============================================================================
# 1. COMPREHENSIVE BRAND REGISTRY (25 ASEAN & GLOBAL INSTITUTIONS)
# First-party source verified from Cue Research Audit (Oct 2026)
# ==============================================================================
DEFAULT_BRAND_WHITELIST: List[Dict[str, Any]] = [
    # --- Vietnam Major Institutions ---
    {
        "id": "vietcombank",
        "name": "Vietcombank",
        "keywords": ["vietcombank", "vcb", "vcb digibank", "ngân hàng tmcp ngoại thương việt nam", "ngân hàng ngoại thương việt nam"],
        "official_domains": ["vietcombank.com.vn"],
        "category": "Banking (Vietnam)"
    },
    {
        "id": "vietinbank",
        "name": "VietinBank",
        "keywords": ["vietinbank", "vietinbank ipay", "vietinbank efast", "ngân hàng tmcp công thương việt nam", "vietnam joint stock commercial bank for industry and trade"],
        "official_domains": ["vietinbank.vn"],
        "category": "Banking (Vietnam)"
    },
    {
        "id": "bidv",
        "name": "BIDV",
        "keywords": ["bidv", "bidv smartbanking", "bidv e-pay", "ngân hàng tmcp đầu tư và phát triển việt nam"],
        "official_domains": ["bidv.com.vn", "bidvinfo.com.vn"],
        "category": "Banking (Vietnam)"
    },
    {
        "id": "techcombank",
        "name": "Techcombank",
        "keywords": ["techcombank", "tcb", "ngân hàng kỹ thương việt nam"],
        "official_domains": ["techcombank.com.vn", "techcombank.com"],
        "category": "Banking (Vietnam)"
    },
    {
        "id": "mbbank",
        "name": "MB Bank",
        "keywords": ["mb bank", "mbbank", "ngân hàng quân đội"],
        "official_domains": ["mbbank.com.vn"],
        "category": "Banking (Vietnam)"
    },
    {
        "id": "momo",
        "name": "MoMo",
        "keywords": ["momo", "ví momo", "m_service", "momo doanh nghiệp"],
        "official_domains": ["momo.vn", "momo.careers"],
        "category": "Fintech (Vietnam)"
    },
    {
        "id": "zalopay",
        "name": "ZaloPay",
        "keywords": ["zalopay", "ví zalopay"],
        "official_domains": ["zalopay.vn", "zalopay.com.vn"],
        "category": "Fintech (Vietnam)"
    },
    {
        "id": "vneid",
        "name": "VNeID",
        "keywords": ["vneid", "định danh điện tử", "bộ công an", "dịch vụ công"],
        "official_domains": ["vneid.gov.vn", "dichvucong.gov.vn"],
        "category": "Government (Vietnam)"
    },

    # --- Malaysia Major Institutions ---
    {
        "id": "maybank",
        "name": "Maybank",
        "keywords": ["maybank", "maybank2u", "mae by maybank2u", "malayan banking"],
        "official_domains": ["maybank2u.com.my", "maybank.com", "maybank.com.my"],
        "category": "Banking (Malaysia)"
    },
    {
        "id": "cimb",
        "name": "CIMB",
        "keywords": ["cimb", "cimb clicks", "cimbclicks", "cimb bank", "cimb niaga"],
        "official_domains": [
            "cimbclicks.com.my", "cimb.com.my", "cimb.com", "cimbniaga.co.id",
            "cimb.com.sg", "cimbthai.com", "cimbbank.com.kh", "cimbbank.com.vn", "cimbbank.com.ph"
        ],
        "category": "Banking (Malaysia / ASEAN)"
    },
    {
        "id": "touchngo",
        "name": "Touch 'n Go eWallet",
        "keywords": ["touch 'n go", "touchngo", "tng ewallet", "tng digital"],
        "official_domains": ["touchngo.com.my", "tngdigital.com.my"],
        "category": "Fintech (Malaysia)"
    },
    {
        "id": "publicbank",
        "name": "Public Bank",
        "keywords": ["public bank", "pbebank", "public bank berhad", "pb enterprise"],
        "official_domains": ["pbebank.com", "publicbank.com.my", "publicbankgroup.com", "pbenterprise.com"],
        "category": "Banking (Malaysia)"
    },
    {
        "id": "rhbbank",
        "name": "RHB Bank",
        "keywords": ["rhb", "rhb now", "rhb group", "rhb reflex"],
        "official_domains": ["rhbgroup.com", "rhbgroup.com.my"],
        "category": "Banking (Malaysia)"
    },
    {
        "id": "hongleong",
        "name": "Hong Leong Bank",
        "keywords": ["hong leong", "hlb connect", "hong leong connect"],
        "official_domains": ["hlb.com.my", "hongleongconnect.my"],
        "category": "Banking (Malaysia)"
    },

    # --- Singapore & Regional Hub ---
    {
        "id": "dbs",
        "name": "DBS",
        "keywords": ["dbs", "dbs bank", "dbs digibank", "posb"],
        "official_domains": ["dbs.com.sg", "dbs.com", "dbs.id"],
        "category": "Banking (Singapore / ASEAN)"
    },
    {
        "id": "ocbc",
        "name": "OCBC",
        "keywords": ["ocbc", "ocbc bank"],
        "official_domains": ["ocbc.com", "ocbc.com.my", "ocbc.id"],
        "category": "Banking (Singapore / ASEAN)"
    },
    {
        "id": "uob",
        "name": "UOB",
        "keywords": ["uob", "united overseas bank", "uob tmrw"],
        "official_domains": ["uob.com", "uob.com.sg", "uobgroup.com"],
        "category": "Banking (Singapore / ASEAN)"
    },

    # --- Indonesia Institutions ---
    {
        "id": "bca",
        "name": "BCA",
        "keywords": ["bca", "klikbca", "bank central asia"],
        "official_domains": ["bca.co.id", "klikbca.com"],
        "category": "Banking (Indonesia)"
    },
    {
        "id": "bankmandiri",
        "name": "Bank Mandiri",
        "keywords": ["mandiri", "bank mandiri", "livin by mandiri"],
        "official_domains": ["bankmandiri.co.id", "mandirikartukredit.com", "koprabymandiri.com", "bmri.id"],
        "category": "Banking (Indonesia)"
    },
    {
        "id": "bni",
        "name": "BNI",
        "keywords": ["bni", "bank negara indonesia"],
        "official_domains": ["bni.co.id"],
        "category": "Banking (Indonesia)"
    },
    {
        "id": "bri",
        "name": "BRI",
        "keywords": ["bri", "bank rakyat indonesia", "brimo"],
        "official_domains": ["bri.co.id", "ir-bri.com"],
        "category": "Banking (Indonesia)"
    },
    {
        "id": "dana",
        "name": "DANA",
        "keywords": ["dana indonesia", "dompet digital dana"],
        "official_domains": ["dana.id"],
        "category": "Fintech (Indonesia)"
    },
    {
        "id": "gopay",
        "name": "GoPay",
        "keywords": ["gopay", "go-pay", "goto financial"],
        "official_domains": ["gopay.co.id"],
        "category": "Fintech (Indonesia)"
    },

    # --- Thailand Institutions ---
    {
        "id": "bangkokbank",
        "name": "Bangkok Bank",
        "keywords": ["bangkok bank", "bualuang ibanking"],
        "official_domains": ["bangkokbank.com", "bangkokbanksme.com"],
        "category": "Banking (Thailand)"
    },
    {
        "id": "kbank",
        "name": "KBank",
        "keywords": ["kbank", "kasikornbank", "k plus"],
        "official_domains": ["kasikornbank.com"],
        "category": "Banking (Thailand)"
    },
    {
        "id": "scb",
        "name": "SCB",
        "keywords": ["scb", "siam commercial bank", "scb easy"],
        "official_domains": ["scb.co.th"],
        "category": "Banking (Thailand)"
    },
    {
        "id": "krungthai",
        "name": "Krungthai Bank",
        "keywords": ["krungthai", "ktb", "krungthai next"],
        "official_domains": ["krungthai.com", "ktb.co.th"],
        "category": "Banking (Thailand)"
    },
    {
        "id": "truemoney",
        "name": "TrueMoney",
        "keywords": ["truemoney", "true money wallet"],
        "official_domains": ["truemoney.com", "truemoney.co.id", "truemoney.com.vn", "truemoney.com.kh", "truemoney.com.ph", "truemoney.com.my"],
        "category": "Fintech (Thailand / ASEAN)"
    },

    # --- Philippines Institutions ---
    {
        "id": "gcash",
        "name": "GCash",
        "keywords": ["gcash", "mynt"],
        "official_domains": ["gcash.com", "mynt.com.ph"],
        "category": "Fintech (Philippines)"
    },

    # --- Global Tech & Financial Services ---
    {
        "id": "shopee",
        "name": "Shopee",
        "keywords": ["shopee", "shopeepay"],
        "official_domains": ["shopee.vn", "shopee.com.my", "shopee.com", "shopee.co.id", "shopee.co.th", "shopee.ph", "shopee.sg"],
        "category": "E-Commerce"
    },
    {
        "id": "paypal",
        "name": "PayPal",
        "keywords": ["paypal", "paypal holdings"],
        "official_domains": ["paypal.com"],
        "category": "Fintech (Global)"
    },
    {
        "id": "binance",
        "name": "Binance",
        "keywords": ["binance", "binance exchange"],
        "official_domains": ["binance.com", "binance.me"],
        "category": "Crypto"
    },
    {
        "id": "google",
        "name": "Google",
        "keywords": ["google account", "đăng nhập google", "sign in with google"],
        "official_domains": ["google.com", "accounts.google.com"],
        "category": "Tech (Global)"
    },
    {
        "id": "microsoft",
        "name": "Microsoft",
        "keywords": ["microsoft account", "đăng nhập microsoft", "outlook", "login.microsoftonline.com"],
        "official_domains": ["microsoft.com", "live.com", "login.microsoftonline.com"],
        "category": "Tech (Global)"
    }
]

def load_effective_brand_whitelist() -> List[Dict[str, Any]]:
    """
    Pluggable Whitelist Loader: Combines the built-in verified registry
    with dynamic external JSON database provided by Cue (brand_whitelist.json).
    """
    brand_dict = {b["id"]: dict(b) for b in DEFAULT_BRAND_WHITELIST}
    candidates = [
        Path(__file__).resolve().parent / "data" / "brand_whitelist.json",
        Path(__file__).resolve().parent.parent.parent / "Cue agents gửi Anti" / "Aletheor_Phase1_All_Deliverables_20261014" / "data" / "brand_whitelist.json"
    ]
    for c in candidates:
        if c.exists():
            try:
                with open(c, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    for raw in data.get("brands", []):
                        b_id = raw.get("id")
                        if not b_id:
                            continue
                        name = raw.get("brand") or raw.get("name") or b_id
                        keywords = [k.lower() for k in (raw.get("title_dom_keywords", []) + raw.get("brand_aliases", []))]
                        keywords.append(name.lower())
                        domains = [d.lower() for d in (raw.get("official_root_domains", []) or raw.get("official_domains", []))]
                        cat = raw.get("market") or raw.get("category", "General")

                        if b_id in brand_dict:
                            existing = brand_dict[b_id]
                            all_kws = list(dict.fromkeys(existing["keywords"] + keywords))
                            all_doms = list(dict.fromkeys(existing["official_domains"] + domains))
                            existing["keywords"] = [k for k in all_kws if k]
                            existing["official_domains"] = [d for d in all_doms if d]
                        else:
                            brand_dict[b_id] = {
                                "id": b_id,
                                "name": name,
                                "keywords": list(dict.fromkeys([k for k in keywords if k])),
                                "official_domains": list(dict.fromkeys([d for d in domains if d])),
                                "category": cat
                            }
                break
            except Exception:
                pass
    return list(brand_dict.values())

BRAND_WHITELIST: List[Dict[str, Any]] = load_effective_brand_whitelist()

# ==============================================================================
# 2. THREAT PATTERNS & REGEX SIGNATURES
# ==============================================================================

# Hard domain blacklist: any URL whose hostname contains one of these substrings
# is blocked instantly with a DANGER verdict, bypassing all other pipeline layers.
BLACKLIST_DOMAINS = [
    "bet88.ph",
    "bet88",
]
RAW_IP_REGEX = re.compile(
    r"^https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$)",
    re.IGNORECASE
)

SUSPICIOUS_WEBHOOK_DOMAINS = [
    "api.telegram.org",
    "discord.com/api/webhooks",
    "discordapp.com/api/webhooks",
    "webhook.site",
    "requestbin.com",
    "hookdeck.com",
    "pipedream.net",
    "ngrok-free.app",
    "ngrok.io",
    "serveo.net",
    "loca.lt",
    "pagekite.me",
    "trycloudflare.com",
    "script.google.com/macros",
    "maker.ifttt.com",
    "hooks.zapier.com",
    "webhook.pipe",
    "webhook.pipedream",
    "api.pushbullet.com",
    "hooks.slack.com",
    "formspree.io",
    "formsubmit.co",
    "getform.io",
    "formcarry.com",
    "99inbound.com",
    "httpbin.org/post"
]

HIGH_RISK_TLDS = {
    "xyz", "top", "buzz", "club", "work", "click", "link",
    "cfd", "monster", "gq", "ml", "cf", "tk", "ga", "rest",
    "sbs", "surf", "icu", "cam", "fit"
}

# Psychological urgency keywords
URGENCY_KEYWORDS = [
    "khóa tài khoản", "tạm ngừng dịch vụ", "phong tỏa tài khoản",
    "lệnh bắt tạm giam", "bộ công an", "viện kiểm sát", "cục an ninh mạng",
    "nộp phạt khẩn cấp", "trong vòng 24 giờ", "trong vòng 24h", "hết hạn trong ngày",
    "tài khoản bị đình chỉ", "nghi vấn rửa tiền", "xác thực ngay để không bị khóa",
    "account suspended", "urgent action required", "immediate verification", "action required immediately"
]

# Portal login claim titles
PORTAL_LOGIN_TITLES = [
    "đăng nhập tài khoản", "online banking login", "internet banking",
    "xác thực smart otp", "xác thực giao dịch", "xác thực otp",
    "cimb clicks login", "maybank2u login", "vcb digibank login"
]

# ==============================================================================
# 3. SCORING WEIGHTS & THRESHOLDS (MATHEMATICALLY BOUNDED XAI)
# ==============================================================================
INITIAL_TRUST_SCORE = 100

# Scoring penalties
PENALTY_CREDENTIAL_TRAP = 85
PENALTY_DOMAIN_TYPOSQUATTING = 75
PENALTY_RAW_IP_FORM_ACTION = 85
PENALTY_WEBHOOK_EXFILTRATION = 90
PENALTY_CROSS_ORIGIN_SENSITIVE_FORM = 50
PENALTY_URGENCY_MANIPULATION = 35
PENALTY_HIGH_DEAD_LINKS = 25
PENALTY_HIGH_RISK_TLD = 25
PENALTY_HIGH_DOMAIN_ENTROPY = 20
PENALTY_HIGH_EXTERNAL_LINK_RATIO = 15
PENALTY_IP_IN_PAGE_URL = 40

# Verdict thresholds
VERDICT_DANGER_THRESHOLD = 45
VERDICT_WARNING_THRESHOLD = 75
