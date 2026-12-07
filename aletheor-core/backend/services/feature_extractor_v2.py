"""
ALETHEOR AI — 120-Dimensional Multi-Modal Feature Extractor (Plan 03 Implementation)
Extracts 120 mathematical, topological, visual, and network features:
- Group 1 (Indices 0..39): Lexical & Morphological URL (40 features)
- Group 2 (Indices 40..74): DOM Graph & Form Exfiltration (35 features)
- Group 3 (Indices 75..99): Visual Identity & Brand Spoofing (25 features)
- Group 4 (Indices 100..119): Network Graph & SSL Infrastructure (20 features)

Engineered for sub-15ms extraction latency on CPU.
"""

import math
import re
from typing import Dict, Any, List, Optional, Tuple
from urllib.parse import urlparse
from bs4 import BeautifulSoup
import tldextract

HIGH_RISK_TLDS = {
    "xyz", "top", "click", "cc", "buzz", "icu", "site", "online", "vip", "club",
    "work", "rest", "surf", "monster", "cfd", "sbs", "beauty", "hair", "skin",
    "quest", "cyou", "fit", "cf", "gq", "ml", "tk", "ga", "pw", "bid", "loan"
}

TOP_FINANCIAL_BRANDS = [
    "vietcombank", "techcombank", "bidv", "mbbank", "acb", "vpbank",
    "tpbank", "sacombank", "vib", "shb", "msb", "ocb", "seabank",
    "maybank", "cimb", "publicbank", "rhb", "hongleong", "ambank",
    "paypal", "chase", "bankofamerica", "wellsfargo", "citibank",
    "apple", "google", "microsoft", "facebook", "amazon", "netflix"
]

URGENCY_KEYWORDS = [
    "khóa", "tạm khóa", "xác minh", "xac minh", "khẩn cấp", "khan cap",
    "bị treo", "bi treo", "24h", "hết hạn", "het han",
    "cảnh báo", "canh bao", "đình chỉ", "dinh chi", "vi phạm", "vi pham",
    "suspended", "urgent", "immediate", "verify", "lock", "terminate",
    "unusual activity", "unauthorized", "confirm your", "action required",
    "tài khoản bị", "tai khoan bi", "xác nhận", "xac nhan"
]

GAMBLING_KEYWORDS = [
    "casino", "cá cược", "kèo bóng", "nổ hũ", "tài xỉu", "xóc đĩa", "baccarat",
    "lô đề", "đổi thưởng", "bắn cá", "slot", "betting", "poker", "roulette"
]

PONZI_KEYWORDS = [
    "giật đơn", "làm nhiệm vụ", "kiếm tiền online", "nhận hoa hồng", "shopee giật đơn",
    "đầu tư sinh lời", "nạp tiền nhận thưởng", "order brushing", "task investment"
]

BULLETPROOF_ASNS = {"AS135905", "AS200019", "AS49870", "AS51852", "AS57523", "AS60117"}


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    length = len(s)
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    ent = 0.0
    for count in freq.values():
        p = count / length
        ent -= p * math.log2(p)
    return round(ent, 4)


def _damerau_levenshtein(s1: str, s2: str) -> int:
    d = {}
    len1, len2 = len(s1), len(s2)
    for i in range(-1, len1 + 1):
        d[(i, -1)] = i + 1
    for j in range(-1, len2 + 1):
        d[(-1, j)] = j + 1

    for i in range(len1):
        for j in range(len2):
            cost = 0 if s1[i] == s2[j] else 1
            d[(i, j)] = min(
                d[(i - 1, j)] + 1,        # deletion
                d[(i, j - 1)] + 1,        # insertion
                d[(i - 1, j - 1)] + cost  # substitution
            )
            if i > 0 and j > 0 and s1[i] == s2[j - 1] and s1[i - 1] == s2[j]:
                d[(i, j)] = min(d[(i, j)], d[(i - 2, j - 2)] + cost) # transposition
    return d[(len1 - 1, len2 - 1)]


class FeatureExtractor120D:
    """
    Extracts high-fidelity 120-dimensional feature vectors conforming to Plan 03.
    """

    FEATURE_NAMES: List[str] = [
        # --- Group 1: Lexical & Morphological URL (40 features: 0..39) ---
        "url_length", "domain_length", "subdomain_length", "path_length", "query_length",
        "shannon_entropy_url", "shannon_entropy_domain", "shannon_entropy_subdomain", "shannon_entropy_path",
        "count_dots", "count_hyphens", "count_underscores", "count_slashes",
        "count_question_marks", "count_equals", "count_ampersands", "count_at_symbols", "count_percent",
        "count_digits", "digit_ratio_url", "digit_ratio_domain", "letter_ratio_url", "vowel_consonant_ratio_domain",
        "is_raw_ip", "subdomain_count", "consecutive_consonant_max", "consecutive_digit_max",
        "has_punycode_or_idn", "has_port", "high_risk_tld_flag",
        "kw_login", "kw_verify", "kw_secure", "kw_account", "kw_update",
        "kw_bank", "kw_otp", "kw_auth", "kw_portal", "min_damerau_levenshtein_brand_sim",

        # --- Group 2: DOM Graph & Form Exfiltration (35 features: 40..74) ---
        "total_links", "null_links_count", "null_links_ratio", "external_links_count", "external_links_ratio",
        "total_forms", "has_password_field", "has_otp_field", "password_field_count",
        "text_input_count", "hidden_input_count", "sensitive_input_density",
        "has_formless_password", "formless_input_ratio", "form_action_disparity_vector",
        "has_telegram_sink", "has_discord_sink", "insecure_form_action_count", "empty_form_action_count",
        "iframe_count", "nested_iframe_flag", "svg_cloaking_count",
        "dom_total_nodes", "dom_depth_max", "text_to_html_ratio", "button_count",
        "external_asset_ratio", "external_script_count", "external_script_ratio",
        "has_password_strength_meter", "has_captcha_presence",
        "social_engineering_urgency_score", "gambling_keywords_score", "ponzi_keywords_score",
        "form_method_post_ratio",

        # --- Group 3: Visual Identity & Brand Spoofing (25 features: 75..99) ---
        "favicon_murmur3_hash", "has_custom_favicon", "is_visual_spoof_favicon", "resource_parasitism_ratio",
        "cloned_signature_detected", "brand_in_title_not_domain", "bitb_fake_window_detected",
        "has_canvas_element", "css_hidden_overlay_detected", "title_length", "title_word_count", "title_entropy",
        "logo_image_count", "external_image_ratio", "broken_image_count",
        "meta_viewport_present", "meta_og_title_present", "meta_og_image_present",
        "stylesheet_count", "external_stylesheet_ratio", "inline_style_tag_count",
        "font_awesome_or_icon_font", "modal_dialog_presence", "copyright_year_match",
        "brand_visual_disparity_score",

        # --- Group 4: Network Graph & SSL Infrastructure (20 features: 100..119) ---
        "has_ssl", "cert_valid_days", "is_free_ssl", "cert_is_ev_ov",
        "redirect_hops", "http_status_code", "response_latency_ms",
        "estimated_domain_age_days", "is_new_domain_under_30d", "is_new_domain_under_14d",
        "asn_reputation_penalty", "asn_country_code_encoded", "domain_tld_country_match",
        "dns_cname_chain_length", "is_cloudflare_protected", "is_aws_hosted",
        "is_gcp_hosted", "is_azure_hosted", "is_fast_flux_ip_churn", "network_risk_composite"
    ]

    def __init__(self) -> None:
        self.extractor = tldextract.TLDExtract(suffix_list_urls=None)
        assert len(self.FEATURE_NAMES) == 120, f"Expected 120 feature names, got {len(self.FEATURE_NAMES)}"

    def extract(
        self,
        url: str,
        dom_telemetry: Optional[Dict[str, Any]] = None,
        ssl_info: Optional[Dict[str, Any]] = None,
        html_content: Optional[str] = None
    ) -> List[float]:
        """
        Extracts exactly 120 numerical features for a single URL and its forensic telemetry.
        """
        feats: List[float] = []
        dom = dom_telemetry or {}
        ssl_data = ssl_info or {}

        # -------------------------------------------------------------
        # Parsing URL
        # -------------------------------------------------------------
        parsed = urlparse(url)
        clean_host = (parsed.netloc or parsed.path.split('/')[0]).split(':')[0].strip().lower()
        ext = self.extractor(clean_host)

        domain = (ext.domain or "").lower()
        subdomain = (ext.subdomain or "").lower()
        suffix = (ext.suffix or "").lower()
        root_domain = f"{domain}.{suffix}" if (domain and suffix) else clean_host
        path = (parsed.path or "").lower()
        query = (parsed.query or "").lower()

        # -------------------------------------------------------------
        # Group 1: Lexical & Morphological URL (40 features)
        # -------------------------------------------------------------
        feats.append(float(len(url)))
        feats.append(float(len(domain)))
        feats.append(float(len(subdomain)))
        feats.append(float(len(path)))
        feats.append(float(len(query)))

        feats.append(float(_shannon_entropy(url)))
        feats.append(float(_shannon_entropy(domain)))
        feats.append(float(_shannon_entropy(subdomain)))
        feats.append(float(_shannon_entropy(path)))

        feats.append(float(url.count('.')))
        feats.append(float(url.count('-')))
        feats.append(float(url.count('_')))
        feats.append(float(url.count('/')))
        feats.append(float(url.count('?')))
        feats.append(float(url.count('=')))
        feats.append(float(url.count('&')))
        feats.append(float(url.count('@')))
        feats.append(float(url.count('%')))

        num_digits = sum(c.isdigit() for c in url)
        feats.append(float(num_digits))
        feats.append(round(num_digits / max(1, len(url)), 4))
        feats.append(round(sum(c.isdigit() for c in domain) / max(1, len(domain)), 4))
        feats.append(round(sum(c.isalpha() for c in url) / max(1, len(url)), 4))

        # Vowel / consonant ratio
        vowels = sum(c in "aeiou" for c in domain)
        consonants = sum(c.isalpha() and c not in "aeiou" for c in domain)
        feats.append(round(vowels / max(1, consonants), 4))

        # Raw IP check
        is_raw_ip = 1.0 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", clean_host) else 0.0
        feats.append(is_raw_ip)

        sub_labels = [s for s in subdomain.split('.') if s]
        feats.append(float(len(sub_labels)))

        # Consecutive consonants / digits
        consec_c = max([len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxyz]+", domain)] or [0])
        consec_d = max([len(m) for m in re.findall(r"\d+", domain)] or [0])
        feats.append(float(consec_c))
        feats.append(float(consec_d))

        has_idn = 1.0 if ("xn--" in clean_host or any(ord(c) > 127 for c in clean_host)) else 0.0
        feats.append(has_idn)
        feats.append(1.0 if ":" in parsed.netloc and not clean_host.startswith("[") else 0.0)

        tld_flag = 1.0 if suffix in HIGH_RISK_TLDS else 0.0
        feats.append(tld_flag)

        # Keyword checks in domain or path
        combined_text = f"{domain} {path} {query}"
        for kw in ["login", "verify", "secure", "account", "update", "bank", "otp", "auth", "portal"]:
            feats.append(1.0 if kw in combined_text else 0.0)

        # Minimum Damerau-Levenshtein similarity to financial brands
        max_sim = 0.0
        if domain:
            for b in TOP_FINANCIAL_BRANDS:
                d = _damerau_levenshtein(domain, b)
                sim = 1.0 - (d / max(len(domain), len(b)))
                if sim > max_sim:
                    max_sim = sim
        feats.append(round(max(0.0, max_sim), 4))

        assert len(feats) == 40, f"Lexical features count mismatch: {len(feats)}"

        # -------------------------------------------------------------
        # Parsing HTML DOM if provided or fallback to dom_telemetry
        # -------------------------------------------------------------
        soup = None
        if html_content:
            soup = BeautifulSoup(html_content[:100000], "html.parser")

        # -------------------------------------------------------------
        # Group 2: DOM Graph & Form Exfiltration (35 features)
        # -------------------------------------------------------------
        # Compute link metrics from HTML soup if available, else fallback to telemetry
        if soup:
            all_links = soup.find_all("a")
            total_links = float(len(all_links))
            null_count = 0.0
            for a in all_links:
                href = (a.get("href") or "").strip()
                if href in ("", "#", "javascript:void(0)", "javascript:;", "javascript:void(0);", "#!") or href.startswith("javascript:"):
                    null_count += 1.0
            null_ratio = round(null_count / max(1.0, total_links), 4)
        else:
            total_links = float(dom.get("total_links") or 0)
            null_ratio = float(dom.get("null_links_ratio") or 0.0)
            null_count = round(total_links * null_ratio)

        external_asset_ratio = float(dom.get("external_asset_ratio") or 0.0)

        feats.append(total_links)
        feats.append(float(null_count))
        feats.append(null_ratio)

        # External links
        ext_links_count = 0.0
        if soup:
            for a in soup.find_all("a"):
                href = (a.get("href") or "").strip()
                if href.startswith("http://") or href.startswith("https://"):
                    h = urlparse(href).netloc.split(':')[0].lower()
                    if h and self.extractor(h).domain != domain:
                        ext_links_count += 1.0
        feats.append(ext_links_count)
        feats.append(round(ext_links_count / max(1.0, total_links), 4))

        forms = soup.find_all("form") if soup else []
        total_forms = float(len(forms)) if soup else float(len(dom.get("form_actions", [])))
        feats.append(total_forms)

        has_pwd = 1.0 if (dom.get("has_password") or (soup and soup.find("input", {"type": "password"}))) else 0.0
        has_otp = 1.0 if (dom.get("has_otp") or (soup and any("otp" in (i.get("name", "") + i.get("id", "")).lower() for i in soup.find_all("input")))) else 0.0
        feats.append(has_pwd)
        feats.append(has_otp)

        inputs = soup.find_all("input") if soup else []
        pwd_inputs = sum(1 for i in inputs if (i.get("type") or "").lower() == "password") if soup else (1 if has_pwd else 0)
        text_inputs = sum(1 for i in inputs if (i.get("type") or "text").lower() in ("text", "email", "tel")) if soup else 1
        hidden_inputs = sum(1 for i in inputs if (i.get("type") or "").lower() == "hidden") if soup else 0

        feats.append(float(pwd_inputs))
        feats.append(float(text_inputs))
        feats.append(float(hidden_inputs))

        total_inputs = len(inputs) if soup else (pwd_inputs + text_inputs + hidden_inputs)
        sens_density = (pwd_inputs + (1 if has_otp else 0)) / max(1, total_inputs)
        feats.append(round(float(sens_density), 4))

        has_formless = 1.0 if dom.get("has_formless_password") else 0.0
        if soup and not has_formless:
            for inp in inputs:
                if (inp.get("type") or "").lower() == "password" and not inp.find_parent("form"):
                    has_formless = 1.0
                    break
        feats.append(has_formless)
        feats.append(1.0 if (has_formless and pwd_inputs > 0) else 0.0)

        # Form disparity vector
        form_actions = dom.get("form_actions") or []
        if soup:
            form_actions = [f.get("action", "").strip() for f in forms if f.get("action")]
        disparity_vector = 0.0
        has_telegram = 0.0
        has_discord = 0.0
        insecure_form = 0.0
        empty_form = 0.0

        for fa in form_actions:
            if not fa or fa in ("#", "javascript:void(0)"):
                empty_form += 1.0
            if "api.telegram.org" in fa:
                has_telegram = 1.0
                disparity_vector = 2.0
            if "discord.com/api/webhooks" in fa or "discordapp.com/api/webhooks" in fa:
                has_discord = 1.0
                disparity_vector = 2.0
            if fa.startswith("http://") and url.startswith("https://"):
                insecure_form += 1.0
            fa_host = urlparse(fa).netloc.split(':')[0].lower()
            if fa_host and disparity_vector < 2.0:
                if self.extractor(fa_host).domain != domain:
                    disparity_vector = 1.0

        feats.append(disparity_vector)
        feats.append(has_telegram)
        feats.append(has_discord)
        feats.append(insecure_form)
        feats.append(empty_form)

        iframes = soup.find_all("iframe") if soup else []
        feats.append(float(len(iframes)))
        has_nested = 1.0 if (
            dom.get("nested_iframe_flag") or
            any(f.find("iframe") for f in iframes) or
            any("iframe" in (f.get("srcdoc") or "").lower() for f in iframes) or
            ("<iframe" in (html_content or "").lower() and "srcdoc" in (html_content or "").lower())
        ) else 0.0
        feats.append(has_nested)

        svgs = soup.find_all("svg") if soup else []
        svg_cloaks = sum(1 for s in svgs if s.find_parent("a") or s.find("a") or "xlink:href" in str(s))
        feats.append(float(svg_cloaks))

        total_nodes = len(soup.find_all()) if soup else 100
        feats.append(float(total_nodes))

        # Max DOM depth (efficient: sample up to 200 leaf nodes instead of all descendants)
        max_depth = 1
        if soup and soup.body:
            sample_count = 0
            for el in soup.body.descendants:
                if hasattr(el, 'name') and el.name:
                    depth = 0
                    parent = el.parent
                    while parent and depth < 50:
                        depth += 1
                        parent = parent.parent
                    max_depth = max(max_depth, depth)
                    sample_count += 1
                    if sample_count >= 200:
                        break
        feats.append(float(min(50, max_depth)))

        raw_text = soup.get_text(separator=" ", strip=True) if soup else ""
        raw_html_len = len(html_content) if html_content else max(1, len(dom.get("raw_dom_summary", "")))
        feats.append(round(len(raw_text) / max(1, raw_html_len), 4))

        buttons = soup.find_all(["button", "input"]) if soup else []
        btn_count = sum(1 for b in buttons if b.name == "button" or (b.get("type") or "").lower() in ("submit", "button"))
        feats.append(float(btn_count))

        feats.append(external_asset_ratio)

        scripts = soup.find_all("script") if soup else []
        ext_scripts = sum(1 for sc in scripts if (sc.get("src") or "").startswith("http") and self.extractor(urlparse(sc.get("src")).netloc).domain != domain)
        feats.append(float(ext_scripts))
        feats.append(round(ext_scripts / max(1, len(scripts)), 4))

        # Security indicators
        feats.append(1.0 if ("strength" in raw_text.lower() or "độ mạnh mật khẩu" in raw_text.lower()) else 0.0)
        feats.append(1.0 if ("recaptcha" in (html_content or "").lower() or "turnstile" in (html_content or "").lower()) else 0.0)

        # Intent scores
        raw_text_lower = raw_text.lower()
        urgency_score = sum(1 for kw in URGENCY_KEYWORDS if kw in raw_text_lower)
        gambling_score = sum(1 for kw in GAMBLING_KEYWORDS if kw in raw_text_lower)
        ponzi_score = sum(1 for kw in PONZI_KEYWORDS if kw in raw_text_lower)

        feats.append(float(min(10, urgency_score)))
        feats.append(float(min(10, gambling_score)))
        feats.append(float(min(10, ponzi_score)))

        post_forms = sum(1 for f in forms if (f.get("method") or "get").lower() == "post")
        feats.append(round(post_forms / max(1, len(forms)), 4) if forms else 0.0)

        assert len(feats) == 75, f"DOM features count mismatch: {len(feats)}"

        # -------------------------------------------------------------
        # Group 3: Visual Identity & Brand Spoofing (25 features)
        # -------------------------------------------------------------
        fav_hash = float(dom.get("favicon_murmur3") or 0)
        feats.append(round(fav_hash / 1e9, 6) if fav_hash else 0.0)
        feats.append(1.0 if fav_hash != 0 else 0.0)

        # Visual spoof check: favicon exists but domain is NOT the official brand owner
        is_spoof_fav = 0.0
        if fav_hash != 0:
            # Favicon hash present on a non-brand domain => visual spoofing indicator
            for b in TOP_FINANCIAL_BRANDS:
                if b not in root_domain and b not in domain:
                    is_spoof_fav = 1.0
                    break
        feats.append(is_spoof_fav)

        # Resource parasitism ratio: images/icons hotlinked from official brand CDNs
        # This differs from external_asset_ratio (which counts ALL external assets)
        parasitism_ratio = 0.0
        if soup:
            brand_hotlinked = 0
            total_imgs = 0
            for im in soup.find_all("img"):
                src = (im.get("src") or "").lower()
                total_imgs += 1
                for b in TOP_FINANCIAL_BRANDS:
                    if b in src and b not in domain:
                        brand_hotlinked += 1
                        break
            parasitism_ratio = round(brand_hotlinked / max(1, total_imgs), 4)
        feats.append(parasitism_ratio)

        cloned_sig = 1.0 if dom.get("cloned_signature_detected") else 0.0
        feats.append(cloned_sig)

        title = dom.get("title") or (soup.title.string.strip() if (soup and soup.title and soup.title.string) else "")
        title_lower = title.lower()

        # Brand in title not in domain
        brand_in_title = 0.0
        for b in TOP_FINANCIAL_BRANDS:
            if b in title_lower and b not in domain:
                brand_in_title = 1.0
                break
        feats.append(brand_in_title)

        bitb = 1.0 if ("bitb" in str(dom) or "window-header" in (html_content or "").lower()) else 0.0
        feats.append(bitb)

        has_canvas = 1.0 if (soup and soup.find("canvas")) else 0.0
        feats.append(has_canvas)

        has_overlay = 1.0 if ("position: fixed" in (html_content or "") and "z-index: 999" in (html_content or "")) else 0.0
        feats.append(has_overlay)

        feats.append(float(len(title)))
        feats.append(float(len(title.split())))
        feats.append(float(_shannon_entropy(title)))

        imgs = soup.find_all("img") if soup else []
        logo_imgs = sum(1 for im in imgs if "logo" in (im.get("class", [""])[0] + im.get("id", "") + im.get("alt", "") + im.get("src", "")).lower())
        feats.append(float(logo_imgs))

        ext_imgs = sum(1 for im in imgs if (im.get("src") or "").startswith("http") and self.extractor(urlparse(im.get("src")).netloc).domain != domain)
        feats.append(round(ext_imgs / max(1, len(imgs)), 4))

        broken_imgs = sum(1 for im in imgs if not im.get("src") or im.get("src") == "#")
        feats.append(float(broken_imgs))

        feats.append(1.0 if (soup and soup.find("meta", {"name": "viewport"})) else 0.0)
        feats.append(1.0 if (soup and soup.find("meta", {"property": "og:title"})) else 0.0)
        feats.append(1.0 if (soup and soup.find("meta", {"property": "og:image"})) else 0.0)

        css_links = soup.find_all("link", rel=lambda r: r and "stylesheet" in r) if soup else []
        feats.append(float(len(css_links)))

        ext_css = sum(1 for c in css_links if (c.get("href") or "").startswith("http") and self.extractor(urlparse(c.get("href")).netloc).domain != domain)
        feats.append(round(ext_css / max(1, len(css_links)), 4))

        style_tags = soup.find_all("style") if soup else []
        feats.append(float(len(style_tags)))

        has_fontawesome = 1.0 if ("font-awesome" in (html_content or "") or "fa-" in (html_content or "")) else 0.0
        feats.append(has_fontawesome)

        has_modal = 1.0 if ("modal" in (html_content or "").lower() or "dialog" in (html_content or "").lower()) else 0.0
        feats.append(has_modal)

        has_curr_year = 1.0 if any(yr in (html_content or "") for yr in ["2024", "2025", "2026"]) else 0.0
        feats.append(has_curr_year)

        # Composite brand visual anomaly
        visual_disparity = (brand_in_title * 0.3) + (cloned_sig * 0.25) + (is_spoof_fav * 0.2) + (bitb * 0.15) + (parasitism_ratio * 0.1)
        feats.append(round(visual_disparity, 4))

        assert len(feats) == 100, f"Visual features count mismatch: {len(feats)}"

        # -------------------------------------------------------------
        # Group 4: Network Graph & SSL Infrastructure (20 features)
        # -------------------------------------------------------------
        has_ssl = 1.0 if url.startswith("https://") else 0.0
        feats.append(has_ssl)

        issuer = str(ssl_data.get("issuer") or "").lower()
        is_free_ssl = 1.0 if any(w in issuer for w in ["let's encrypt", "zerossl", "cloudflare", "cpanel"]) else 0.0

        if "valid_days" in ssl_data and ssl_data["valid_days"] is not None:
            cert_days = float(ssl_data["valid_days"])
        else:
            cert_days = 90.0 if is_free_ssl else (365.0 if has_ssl else 0.0)
        feats.append(cert_days)

        feats.append(is_free_ssl)

        is_ov_ev = 1.0 if any(w in issuer for w in ["digicert", "sectigo", "globalsign", "entrust", "ov", "ev"]) else 0.0
        feats.append(is_ov_ev)

        feats.append(float(dom.get("redirect_hops") or 0))
        feats.append(float(dom.get("http_status") or 200))
        feats.append(float(ssl_data.get("response_latency_ms") or 120.0))

        # Domain age heuristic
        age_days = float(ssl_data.get("domain_age_days") or 365.0)
        feats.append(age_days)
        feats.append(1.0 if age_days < 30 else 0.0)
        feats.append(1.0 if age_days < 14 else 0.0)

        # ASN reputation penalty
        asn_str = str(dom.get("asn_number") or ssl_data.get("asn") or "AS0")
        asn_penalty = 1.0 if asn_str in BULLETPROOF_ASNS else 0.0
        feats.append(asn_penalty)

        # Encoded country code
        asn_cc = str(dom.get("asn_country") or "XX").upper()
        cc_encoded = float(sum(ord(c) for c in asn_cc))
        feats.append(cc_encoded)

        # ccTLD match
        tld_cc_match = 1.0 if suffix.endswith(asn_cc.lower()) else 0.0
        feats.append(tld_cc_match)

        cname_depth = float(ssl_data.get("cname_chain_length") or 1.0)
        feats.append(cname_depth)

        feats.append(1.0 if "cloudflare" in issuer or asn_str == "AS13335" else 0.0)
        feats.append(1.0 if "amazon" in issuer or "aws" in asn_str.lower() or asn_str == "AS16509" else 0.0)
        feats.append(1.0 if "google" in issuer or asn_str == "AS15169" else 0.0)
        feats.append(1.0 if "microsoft" in issuer or asn_str == "AS8075" else 0.0)

        is_fast_flux = 1.0 if ssl_data.get("fast_flux_detected") else 0.0
        feats.append(is_fast_flux)

        net_risk = (1.0 - has_ssl) * 0.4 + (asn_penalty * 0.3) + ((1.0 if age_days < 30 else 0.0) * 0.3)
        feats.append(round(net_risk, 4))

        assert len(feats) == 120, f"Final feature vector length mismatch: {len(feats)} != 120"
        return feats
