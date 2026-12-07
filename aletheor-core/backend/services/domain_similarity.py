"""
### File: backend/services/domain_similarity.py
ALETHEOR AI - Mathematical Domain Morphological Forensics
Implements Jaro-Winkler distance, Levenshtein distance, and IDN homoglyph analysis.
Evaluates typosquatting, combosquatting, and homograph character impersonation
against top target institutions without rigid static whitelisting.
"""

from typing import Dict, Any, List, Optional
import unicodedata
import tldextract

from config import BRAND_WHITELIST

# Canonical Latin lookalikes for homoglyph / IDN detection (Cyrillic, Greek, Special Unicode)
HOMOGLYPH_MAP = {
    'а': 'a', 'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x',
    'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w',
    'ɑ': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
    '0': 'o', '1': 'l', '3': 'e', '5': 's', '8': 'b', '@': 'a', '$': 's'
}

# Top high-value brand names & core domains across ASEAN & global financial ecosystem
HIGH_VALUE_DOMAINS = [
    # Vietnam
    "vietcombank.com.vn", "vietinbank.vn", "bidv.com.vn", "techcombank.com.vn", "techcombank.com",
    "mbbank.com.vn", "acb.com.vn", "tpbank.com.vn", "vpbank.com.vn",
    "momo.vn", "zalopay.vn", "vneid.gov.vn", "dichvucong.gov.vn",
    # Malaysia
    "maybank2u.com.my", "maybank.com", "cimbclicks.com.my", "cimb.com.my",
    "publicbank.com.my", "pbebank.com", "rhbgroup.com", "hlb.com.my",
    "touchngo.com.my", "tngdigital.com.my", "mygov.malaysia.gov.my",
    # Regional & Global
    "shopee.vn", "shopee.com.my", "lazada.vn", "lazada.com.my", "zalora.com.my", "zalora.vn",
    "paypal.com", "binance.com", "accounts.google.com", "google.com", "facebook.com",
    "apple.com", "microsoft.com", "netflix.com"
]

# Dynamically include all official domains registered across brands
for _b in BRAND_WHITELIST:
    for _d in _b.get("official_domains", []):
        _d_clean = _d.lower().strip()
        if _d_clean and _d_clean not in HIGH_VALUE_DOMAINS:
            HIGH_VALUE_DOMAINS.append(_d_clean)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Computes exact edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Computes Damerau-Levenshtein distance (optimal string alignment) between two strings.
    Includes transposition operations (e.g., 'ab' -> 'ba'), critical for detecting
    typo combinations commonly used in advanced typosquatting campaigns.
    """
    if len(s1) < len(s2):
        return damerau_levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            cost = 0 if c1 == c2 else 1
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + cost
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    # Calculate transposition adjustments (optimal string alignment variant)
    da = {}
    matrix = [[0] * (len(s2) + 2) for _ in range(len(s1) + 1)]

    matrix[0][1] = matrix[1][0] = 0
    for i in range(1, len(s1) + 1):
        matrix[i + 1][1] = i - 1
        matrix[i + 1][0] = max(i - 1, 0)

    for i in range(1, len(s1) + 1):
        db = 0
        for j in range(1, len(s2) + 1):
            k = da.get((s1[i - 1], s2[j - 1]), 0)
            l = db
            if s1[i - 1] != s2[j - 1]:
                db = j
            matrix[i + 1][j + 1] = min(
                matrix[i][j + 1] + 1,      # deletion
                matrix[i + 1][j] + 1,      # insertion
                matrix[i][j] + 1,          # substitution
                matrix[k][l] + (i - k - 1) + (j - l - 1) + 1  # transposition
            )
        da[s1[i - 1]] = db

    return matrix[len(s1) + 1][len(s2) + 1]


def jaro_winkler_similarity(s1: str, s2: str, p: float = 0.1) -> float:
    """
    Computes Jaro-Winkler string similarity (0.0 to 1.0).
    Higher score indicates higher morphological similarity.
    """
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    if len1 == 0 or len2 == 0:
        return 0.0

    match_distance = (max(len1, len2) // 2) - 1
    if match_distance < 0:
        match_distance = 0

    s1_matches = [False] * len1
    s2_matches = [False] * len2
    matches = 0

    for i in range(len1):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len2)
        for j in range(start, end):
            if s2_matches[j] or s1[i] != s2[j]:
                continue
            s1_matches[i] = True
            s2_matches[j] = True
            matches += 1
            break

    if matches == 0:
        return 0.0

    k = 0
    transpositions = 0
    for i in range(len1):
        if not s1_matches[i]:
            continue
        while not s2_matches[k]:
            k += 1
        if s1[i] != s2[k]:
            transpositions += 1
        k += 1

    transpositions //= 2
    jaro = (
        (matches / len1) +
        (matches / len2) +
        ((matches - transpositions) / matches)
    ) / 3.0

    # Winkler prefix bonus (up to 4 matching initial characters)
    prefix = 0
    for i in range(min(4, min(len1, len2))):
        if s1[i] == s2[i]:
            prefix += 1
        else:
            break

    return round(jaro + (prefix * p * (1.0 - jaro)), 4)


def normalize_homoglyphs(text: str) -> str:
    """Normalizes Unicode confusable characters to standard Latin ASCII."""
    normalized = []
    for char in text:
        decomposed = unicodedata.normalize('NFKD', char)
        base_char = decomposed[0] if decomposed else char
        mapped = HOMOGLYPH_MAP.get(char, HOMOGLYPH_MAP.get(base_char, base_char))
        normalized.append(mapped)
    return "".join(normalized)


class DomainSimilarityAnalyzer:
    """
    Analyzes hostnames and root domains for mathematical typosquatting,
    IDN homograph abuse, and prefix/suffix deception (combosquatting).
    """

    def __init__(self, target_domains: Optional[List[str]] = None) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        self.targets = target_domains or HIGH_VALUE_DOMAINS
        self.target_roots = [self._get_root(d) for d in self.targets]

    def _get_root(self, host_or_url: str) -> str:
        ext = self.extractor(host_or_url.lower())
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return host_or_url.lower().strip()

    def _get_sld(self, host_or_url: str) -> str:
        ext = self.extractor(host_or_url.lower())
        return ext.domain.lower() if ext.domain else host_or_url.lower().strip()

    def analyze(self, current_url_or_host: str) -> Dict[str, Any]:
        """
        Evaluates current URL/domain against high-value target ecosystem.
        Returns risk score, closest matched target, and specific anomaly badge.
        """
        current_host = current_url_or_host.split('/')[0].split(':')[0].strip().lower()
        if "://" in current_url_or_host:
            parsed = current_url_or_host.split("://", 1)[1].split('/')[0]
            current_host = parsed.split(':')[0].strip().lower()

        current_root = self._get_root(current_host)
        current_sld = self._get_sld(current_host)

        # Check if already exactly an official target
        if current_root in self.target_roots or current_host in self.targets:
            return {
                "is_typosquatting": False,
                "is_homograph": False,
                "similarity_score": 1.0,
                "closest_target": current_root,
                "penalty": 0,
                "findings": []
            }

        # Check for IDN Punycode / Homograph tricks
        is_punycode = current_host.startswith("xn--") or ".xn--" in current_host
        normalized_host = normalize_homoglyphs(current_host)
        has_homoglyphs = (normalized_host != current_host)

        findings: List[Dict[str, str]] = []
        highest_similarity = 0.0
        closest_brand = ""
        penalty = 0

        for target in self.targets:
            target_root = self._get_root(target)
            target_sld = self._get_sld(target)

            # Evaluate distance between SLDs (second-level domains)
            # e.g., 'vietcombankk' vs 'vietcombank', 'maybank2u' vs 'maybank-verify'
            sim_sld = jaro_winkler_similarity(current_sld, target_sld)
            lev_sld = levenshtein_distance(current_sld, target_sld)

            # Combosquatting: target brand embedded in SLD or host
            # Exclude short generic dictionary words (e.g. 'live' from live.com)
            is_generic_word = target_sld in {"live", "mail", "news", "shop", "game", "bank", "play", "tech"}
            is_combosquat = (
                len(target_sld) >= 5 and
                not is_generic_word and
                target_sld in current_host and
                current_root != target_root
            )

            if is_combosquat:
                sim_sld = max(sim_sld, 0.95)

            # Also check normalized host for homoglyph attacks
            if has_homoglyphs:
                norm_sim = jaro_winkler_similarity(normalize_homoglyphs(current_sld), target_sld)
                if norm_sim > sim_sld:
                    sim_sld = norm_sim

            if sim_sld > highest_similarity:
                highest_similarity = sim_sld
                closest_brand = target

        # Decision threshold: Combosquatting (brand embedded in host) OR close typosquat (Levenshtein <= 2 with high similarity)
        closest_sld = self._get_sld(closest_brand)
        lev = levenshtein_distance(current_sld, closest_sld)
        is_generic = closest_sld in {"live", "mail", "news", "shop", "game", "bank", "play", "tech"}
        is_embedded_combosquat = (
            len(closest_sld) >= 5 and
            not is_generic and
            closest_sld in current_host and
            current_root != self._get_root(closest_brand)
        )
        is_typo = (current_root != self._get_root(closest_brand)) and (is_embedded_combosquat or (highest_similarity >= 0.88 and lev <= 2))
        is_homograph_attack = has_homoglyphs and highest_similarity >= 0.85

        if is_homograph_attack:
            penalty = 85
            findings.append({
                "badge": "HOMOGRAPH_IDN_ATTACK",
                "detail": (
                    f"Tên miền sử dụng ký tự Unicode đặc biệt/ngụy trang hình thái để giả mạo {closest_brand}. "
                    f"Đây là kỹ thuật tấn công giả mạo thị giác cấp cao (Homoglyph Attack)."
                )
            })
        elif is_typo:
            penalty = 80
            findings.append({
                "badge": "TYPOSQUATTING_DOMAIN",
                "detail": (
                    f"Tên miền có độ tương đồng hình thái đáng ngờ ({highest_similarity:.2f}) với tổ chức chính thức '{closest_brand}'. "
                    f"Cấu trúc '{current_root}' được nhận diện là tên miền mạo danh (Combosquatting/Typosquatting)."
                )
            })

        return {
            "is_typosquatting": is_typo,
            "is_homograph": is_homograph_attack,
            "similarity_score": highest_similarity,
            "closest_target": closest_brand,
            "penalty": penalty,
            "findings": findings
        }
