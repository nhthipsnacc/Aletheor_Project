"""
### File: backend/services/gambling_detector.py
ALETHEOR AI - Hard Category Veto Engine for Gambling & Illegal Betting Platforms
Detects:
1. International Betting Provider Lobbies (Tier 1)
2. Core Betting Operations Terminology across EN, VI, MS, ZH (Tier 2)
3. Advanced Sportsbook Odds Patterns (Handicap, 1X2, Over/Under, Decimal Odds)
4. Domain & Hostname Betting Operator Signatures (e.g., bet88, w88, kubet, 789bet)
5. Anti-DDoS / Cloudflare Security Challenge Evasion (e.g., 'Bet88 — Security Check')
6. Illicit Funding & Channel Hijacking Signals (USDT TRC20, Telegram bot VIP, Zalo kín)
Enforces absolute categorical veto regardless of technical infrastructure quality.
"""

import re
from urllib.parse import urlparse
from typing import Dict, Any, List


class GamblingDetector:
    """
    Precision detector for unlicensed gambling, casino, sportsbook, and lottery operations.
    """

    # Tier 1: International Betting Providers & Live Casino Lobbies
    TIER1_GAMING_LOBBIES: List[str] = [
        "evolution gaming", "pragmatic play", "saba sports", "cmd368", "ae sexy",
        "wm casino", "jili", "pg soft", "dream gaming", "bti sports",
        "spadegaming", "microgaming", "allbet", "sexy baccarat", "playtech casino",
        "asia gaming", "maxbet", "sbobet", "m88", "w88", "fun88", "188bet",
        "bk8", "dafabet", "sv388", "habanero", "red tiger", "cq9", "playngo"
    ]

    # Major Asian & International Gambling Operator Brands
    GAMBLING_OPERATOR_BRANDS: List[str] = [
        "bet88", "w88", "m88", "fun88", "188bet", "fb88", "vn88", "bk8", "dafabet",
        "12bet", "cmd368", "k8", "v9bet", "debet", "zbet", "oxbet", "may88", "sin88",
        "red88", "sv388", "alo789", "bwing", "kubet", "thabet", "shbet", "jun88",
        "hi88", "new88", "f8bet", "789bet", "ok9", "mb66", "78win", "mu88", "sunwin",
        "go88", "rikvip", "hitclub", "789club", "iwin", "b52club", "yo88", "bet365",
        "1xbet", "22bet", "melbet", "mostbet", "parimatch", "stake", "bcgame", "rollbit",
        "roobet", "betway", "betfair", "vbet", "luck8", "qh88", "sm66", "ee88", "sodo",
        "d9bet", "fcb8", "five88", "ta88", "sky88", "nbet", "lixi88", "kto", "kucasino"
    ]

    # Domain / Hostname regex patterns for betting operators
    GAMBLING_DOMAIN_PATTERNS = [
        re.compile(r"(?:^|[-._])(?:bet\d+|\d+bet|w\d{2,3}|m\d{2,3}|fb\d{2}|fun\d{2,3}|vn\d{2,3}|bk\d|ku\d{2,3}|tha\d{2,3})(?:[-._]|$)", re.IGNORECASE),
        re.compile(r"(?:^|[-._])(?:casino\d*|sportsbook|bookmaker|baccarat|roulette|quayhu|nohu|taixiu|xocdia|daga|soicau|lode)(?:[-._]|$)", re.IGNORECASE),
        re.compile(r"\b(?:bet88|w88|m88|fun88|188bet|fb88|vn88|bk8|kubet|thabet|shbet|jun88|hi88|new88|f8bet|789bet|sunwin|go88|rikvip|1xbet|bet365|dafabet)\b", re.IGNORECASE)
    ]

    # Title patterns (matches even when page is behind a Cloudflare / DDoS challenge like "Bet88 — Security Check")
    GAMBLING_TITLE_PATTERNS = [
        re.compile(r"\b(?:bet88|w88|m88|fun88|188bet|fb88|vn88|bk8|kubet|thabet|shbet|jun88|hi88|new88|f8bet|789bet|sunwin|go88|rikvip|1xbet|bet365|dafabet)\b", re.IGNORECASE),
        re.compile(r"\b(?:casino|sportsbook|nhà\s*cái|sòng\s*bạc|kèo\s*nhà\s*cái|tỷ\s*lệ\s*kèo|nổ\s*hũ|tài\s*xỉu|bắn\s*cá|đá\s*gà)\b", re.IGNORECASE)
    ]

    # Tier 2: Core Multilingual Gambling Business Terminology & Mechanics
    TIER2_BETTING_TERMS: List[str] = [
        # Vietnamese
        "vòng cược", "hoàn trả cược", "nổ hũ", "tài xỉu", "tỷ lệ kèo", "kèo nhà cái",
        "cược chấp", "handicap", "live casino", "slot game", "bắn cá đổi thưởng",
        "link vào không bị chặn", "link dự phòng", "hoa hồng đại lý", "đá gà trực tiếp",
        "lô đề online", "xóc đĩa", "bầu cua tôm cá", "bao lô", "đánh đề 1 ăn 99",
        # English & International
        "sportsbook", "live dealer", "jackpot slot", "wagering requirement", "rollover bonus",
        "first deposit match", "free spins", "cashback rebate", "vip affiliate commission",
        # Malay & Indonesian
        "judi online", "slot gacor", "taruhan bola", "bandar togel", "deposit pulsa",
        "agen slot resmi", "bocoran rtp", "maxwin pragmatic", "kasino langsung",
        # Chinese
        "真人视讯", "百家乐", "老虎机", "彩票投注", "体育盘口", "首存红利", "流水返点"
    ]

    # Regex patterns for betting odds & spreads
    ODDS_PATTERNS = [
        re.compile(r"\b(?:kèo|odds|handicap|hdp|tài\s*xỉu|o/u)\s*[:=]?\s*[-+]?\d+(?:\.\d+)?(?:\s*[/_]\s*\d+(?:\.\d+)?)?\b", re.IGNORECASE),
        re.compile(r"\b(?:chấp|over|under)\s*[-+]?\d+(?:\.\d+)?\b", re.IGNORECASE),
        re.compile(r"\b(?:1x2|tỷ\s*lệ\s*châu\s*á|kèo\s*rung|kèo\s*phạt\s*góc)\b", re.IGNORECASE),
        re.compile(r"\b(?:rtp\s*slot|maxwin\s*x\d+)\b", re.IGNORECASE)
    ]

    # Channel hijacking / Illicit money flow patterns
    ILLICIT_CHANNELS = [
        re.compile(r"\b(?:kéo\s*lệnh|kéo\s*tài\s*xỉu|nhóm\s*vip\s*telegram|zalo\s*kín\s*phát\s*lộc)\b", re.IGNORECASE),
        re.compile(r"\b(?:nạp\s*usdt|usdt\s*trc20|ví\s*trc20|tiền\s*ảo\s*cược)\b", re.IGNORECASE),
        re.compile(r"\b(?:t\.me\/[a-zA-Z0-9_]{5,})\b", re.IGNORECASE)
    ]

    def detect(self, text_sample: str, title: str = "", url: str = "") -> Dict[str, Any]:
        """
        Analyzes page content, domain name, metadata, and odds structures for gambling signatures.
        Condition:
          1. Domain matches known betting brand or pattern, OR
          2. Title matches known betting brand, OR
          3. >= 1 Tier 1 keywords, OR
          4. >= 3 Tier 2 keywords, OR
          5. (Odds Pattern AND >= 1 Tier 2) -> is_gambling = True.
        """
        combined = f"{url} {title} {text_sample}".lower()
        title_lower = title.lower()

        try:
            parsed = urlparse(url)
            host = (parsed.netloc or parsed.path.split('/')[0]).split(':')[0].lower()
        except Exception:
            host = ""

        # 1. Check if domain/host matches known gambling brand or domain pattern
        matched_domain_brand = None
        for brand in self.GAMBLING_OPERATOR_BRANDS:
            if brand in host:
                matched_domain_brand = brand
                break

        matched_domain_pattern = False
        for pat in self.GAMBLING_DOMAIN_PATTERNS:
            if pat.search(host):
                matched_domain_pattern = True
                break

        # 2. Check title signatures (catches Cloudflare / anti-DDoS challenges)
        matched_title_brand = None
        for pat in self.GAMBLING_TITLE_PATTERNS:
            found = pat.findall(title_lower)
            if found:
                matched_title_brand = found[0]
                break

        # 3. Content matching
        matched_tier1: List[str] = [kw for kw in self.TIER1_GAMING_LOBBIES if kw in combined]
        matched_tier2: List[str] = [kw for kw in self.TIER2_BETTING_TERMS if kw in combined]

        # 4. Odds & Channel matching
        matched_odds = []
        for pat in self.ODDS_PATTERNS:
            found = pat.findall(combined)
            if found:
                matched_odds.extend(found[:2])

        matched_channels = []
        for pat in self.ILLICIT_CHANNELS:
            found = pat.findall(combined)
            if found:
                matched_channels.extend(found[:2])

        # Composite decision
        is_domain_operator = bool(matched_domain_brand or matched_domain_pattern)
        is_title_operator = bool(matched_title_brand and (is_domain_operator or len(matched_tier2) >= 1 or "security check" in title_lower or "cloudflare" in title_lower))

        is_gambling = (
            is_domain_operator or
            is_title_operator or
            (len(matched_tier1) >= 1) or
            (len(matched_tier2) >= 3) or
            (len(matched_odds) >= 1 and len(matched_tier2) >= 1) or
            (len(matched_channels) >= 1 and len(matched_tier2) >= 2)
        )

        findings: List[Dict[str, str]] = []
        if is_gambling:
            detail_parts = []
            if matched_domain_brand:
                detail_parts.append(f"Tên miền nhà cái: {matched_domain_brand}")
            elif matched_domain_pattern:
                detail_parts.append(f"Cấu trúc tên miền cá cược: {host}")
            if matched_title_brand:
                detail_parts.append(f"Thương hiệu tiêu đề: {matched_title_brand}")
            if matched_tier1:
                detail_parts.append(f"Sảnh cược: {', '.join(matched_tier1[:3])}")
            if matched_tier2:
                detail_parts.append(f"Nghiệp vụ cá cược: {', '.join(matched_tier2[:4])}")
            if matched_odds:
                detail_parts.append(f"Tỷ lệ cược: {', '.join(matched_odds[:2])}")
            if matched_channels:
                detail_parts.append(f"Kênh nạp/rút lậu: {', '.join(matched_channels[:2])}")

            findings.append({
                "badge": "ILLICIT_GAMBLING_PLATFORM",
                "detail": (
                    f"Hệ thống phát hiện nền tảng cá cược/sòng bạc trực tuyến trái phép ({'; '.join(detail_parts)}). "
                    f"Áp dụng cơ chế phủ quyết tuyệt đối (Hard Category Veto) theo chuẩn kiểm duyệt an ninh mạng."
                )
            })

        return {
            "is_gambling": is_gambling,
            "matched_domain_brand": matched_domain_brand,
            "matched_title_brand": matched_title_brand,
            "matched_tier1": matched_tier1,
            "matched_tier2": matched_tier2,
            "matched_odds": matched_odds,
            "matched_channels": matched_channels,
            "findings": findings
        }
