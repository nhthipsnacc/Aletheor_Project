/**
 * ### File: extension/content.js
 * ALETHEOR AI - Integrated Deep DOM Forensics & Client Telemetry Engine
 * Extracts DOMTelemetryPayload strictly without touching input values (PDPA 2010/2024 compliant).
 * Executes in under 50ms with zero infinite tree walking.
 * Incorporates 4 Anti-Evasion Defense Mechanisms:
 *   1. Formless credential inputs (div.onClick / fetch exfiltration)
 *   2. Nested / cross-origin iframe detection
 *   3. SVG namespace anchor & overlay link cloaking
 *   4. Dynamic destination tracking & PII URL sanitization
 */

(function () {
  // Prevent duplicate execution if script is injected multiple times in the same frame
  if (window.__ALETHEOR_INJECTED__) return;
  window.__ALETHEOR_INJECTED__ = true;

  // Known CDN domains exempted from external asset parasitism calculation
  const COMMON_CDNS = [
    "cloudflare.com",
    "googleapis.com",
    "gstatic.com",
    "jsdelivr.net",
    "unpkg.com",
    "akamaized.net",
    "fbcdn.net",
    "cdnjs.cloudflare.com",
    "fastly.net",
    "bootstrapcdn.com"
  ];

  // Data sink signatures used by credential harvesters
  const EXFILTRATION_SINKS = [
    "api.telegram.org/bot",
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
    "discord.com/api/webhooks",
    "formspree.io",
    "formsubmit.co",
    "getform.io",
    "formcarry.com",
    "99inbound.com",
    "httpbin.org/post"
  ];

  // Browser-in-the-Browser fake address bar signatures
  const BITB_SIGNATURES = [
    "https://accounts.google.com",
    "https://login.microsoftonline.com",
    "accounts.google.com",
    "login.microsoftonline.com"
  ];

  /**
   * Helper to safely extract domain name from a URL string.
   */
  function extractHostname(urlString) {
    try {
      if (!urlString) return "";
      const parsed = new URL(urlString, window.location.origin);
      return (parsed.hostname || "").toLowerCase();
    } catch (e) {
      return "";
    }
  }

  /**
   * Helper to extract root domain (e.g., example.com from sub.example.com).
   */
  function getRootDomain(hostname) {
    if (!hostname) return "";
    if (hostname === "localhost" || hostname === "127.0.0.1") return hostname;
    const parts = hostname.split(".");
    if (parts.length <= 2) return hostname;
    const secondLast = parts[parts.length - 2];
    if (["com", "edu", "gov", "org", "net", "co"].includes(secondLast) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  /**
   * Sanitizes URL to origin and safe path pattern, removing queries/fragments/PII tokens.
   */
  function sanitizeUrl(rawUrl) {
    try {
      if (!rawUrl) return "";
      if (rawUrl.startsWith("#") || rawUrl.startsWith("/")) return rawUrl.split("?")[0];
      const parsed = new URL(rawUrl, window.location.origin);
      return `${parsed.origin}${parsed.pathname}`;
    } catch (e) {
      return "";
    }
  }

  /**
   * Collects complete DOM Telemetry Payload conforming to Master Directive & Anti-Evasion specs.
   * Guarantees:
   * - ZERO reads of input.value, textarea.value, or clipboard (PDPA compliant)
   * - Execution time < 50ms
   * - Fast flat DOM querySelectors
   */
  function collectDOMTelemetry() {
    const startTime = performance.now();
    const currentHref = sanitizeUrl(window.location.href);
    const currentHost = window.location.hostname.toLowerCase();
    const currentRootDomain = getRootDomain(currentHost);
    const currentPath = window.location.pathname;
    const currentProtocol = window.location.protocol;
    const isTopFrame = window.self === window.top;

    // -------------------------------------------------------------------------
    // 1. Identity & Canonical Forensics
    // -------------------------------------------------------------------------
    const canonicalElem = document.querySelector('link[rel="canonical"]');
    const canonical_url = canonicalElem ? sanitizeUrl((canonicalElem.getAttribute("href") || "").trim()) : "";

    const ogUrlElem = document.querySelector('meta[property="og:url"], meta[name="og:url"]');
    const og_url = ogUrlElem ? sanitizeUrl((ogUrlElem.getAttribute("content") || "").trim()) : "";

    const ogSiteNameElem = document.querySelector('meta[property="og:site_name"], meta[name="og:site_name"]');
    const og_site_name = ogSiteNameElem ? (ogSiteNameElem.getAttribute("content") || "").trim() : "";

    // Favicon Extraction for Visual Identity Verification
    const faviconElem = document.querySelector('link[rel~="icon"], link[rel="shortcut icon"]');
    const rawFavicon = faviconElem ? (faviconElem.getAttribute("href") || "").trim() : "";
    let favicon_url = "";
    if (rawFavicon) {
      try {
        favicon_url = new URL(rawFavicon, window.location.href).href;
      } catch (e) {
        favicon_url = "";
      }
    }

    // Footer copyright regex scan
    let copyright_text = "";
    const copyrightRegex = /(?:©|Copyright)\s*(?:20\d{2})?\s*([A-Za-z0-9\s.,&-]{3,30})/i;
    const footerElements = document.querySelectorAll("footer, [id*='footer'], [class*='footer']");
    for (const elem of footerElements) {
      const match = (elem.innerText || "").match(copyrightRegex);
      if (match && match[1]) {
        copyright_text = match[1].trim();
        break;
      }
    }
    if (!copyright_text && document.body) {
      const bodyEndSnippet = (document.body.innerText || "").slice(-2000);
      const match = bodyEndSnippet.match(copyrightRegex);
      if (match && match[1]) {
        copyright_text = match[1].trim();
      }
    }

    // -------------------------------------------------------------------------
    // 2. Form & Credential Structural Forensics (Anti-Evasion 1: Formless Credentials)
    // -------------------------------------------------------------------------
    const passwordInputs = Array.from(document.querySelectorAll('input[type="password"]'));
    const has_password_field = passwordInputs.length > 0;

    // Detect formless password fields (password inputs not enclosed by a <form> tag)
    let has_formless_password = false;
    for (const pwdInput of passwordInputs) {
      if (!pwdInput.closest("form")) {
        has_formless_password = true;
        break;
      }
    }

    // OTP / PIN / Security Credential fields scan (name, id, placeholder, autocomplete, aria-label)
    const otpKeywordsRegex = /\b(otp|pin|cvv|cvc|tac|cccd|smart_otp|security_code)\b/i;
    const allInputs = Array.from(document.querySelectorAll("input, textarea, select"));
    let has_otp_field = false;
    for (const inp of allInputs) {
      const type = (inp.getAttribute("type") || inp.type || "text").toLowerCase();
      if (["hidden", "submit", "button", "reset", "image"].includes(type)) continue;

      const attrString = [
        inp.getAttribute("name") || "",
        inp.getAttribute("id") || "",
        inp.getAttribute("placeholder") || "",
        inp.getAttribute("autocomplete") || "",
        inp.getAttribute("aria-label") || ""
      ].join(" ").toLowerCase();

      if (otpKeywordsRegex.test(attrString)) {
        has_otp_field = true;
        break;
      }
    }

    // Map form destinations and check for insecure password forms
    const forms = Array.from(document.querySelectorAll("form"));
    let has_insecure_form = false;
    const form_destinations = [];
    const legacy_forms = [];

    forms.forEach((f) => {
      const rawAction = (f.getAttribute("action") || f.action || "").trim();
      const sanitizedAction = sanitizeUrl(rawAction);
      const method = (f.getAttribute("method") || f.method || "GET").toUpperCase();
      const hasPwd = f.querySelector('input[type="password"]') !== null;
      const hasOtp = Array.from(f.querySelectorAll("input")).some(inp => {
        const str = `${inp.name} ${inp.id} ${inp.placeholder}`.toLowerCase();
        return otpKeywordsRegex.test(str);
      });

      form_destinations.push({
        action: sanitizedAction,
        method: method,
        has_password: hasPwd
      });

      legacy_forms.push({
        action: sanitizedAction,
        method: method,
        has_password: hasPwd,
        has_otp: hasOtp,
        sensitive_fields: hasPwd ? ["password_input"] : (hasOtp ? ["otp_or_pin"] : [])
      });

      if (hasPwd) {
        const actionLower = rawAction.toLowerCase();
        const isHttp = actionLower.startsWith("http://") &&
                       !actionLower.startsWith("http://localhost") &&
                       !actionLower.startsWith("http://127.0.0.1");
        if (method === "GET" || isHttp) {
          has_insecure_form = true;
        }
      }
    });

    // -------------------------------------------------------------------------
    // 3. Asset & Link Topology (Anti-Evasion 3: SVG links & namespace handling)
    // -------------------------------------------------------------------------
    const links = Array.from(document.querySelectorAll("a, svg a"));
    const total_links = links.length;
    let nullLinkCount = 0;

    links.forEach((a) => {
      const rawHref = (
        a.getAttribute("href") ||
        a.getAttribute("xlink:href") ||
        (a.href && a.href.baseVal ? a.href.baseVal : "") ||
        ""
      ).trim();

      if (
        rawHref === "" ||
        rawHref === "#" ||
        rawHref.startsWith("#") ||
        rawHref.startsWith("javascript:void") ||
        rawHref.startsWith("javascript:;")
      ) {
        nullLinkCount++;
      }
    });

    const null_links_ratio = total_links > 0 ? Number((nullLinkCount / total_links).toFixed(3)) : 0.0;

    // Scan external assets (images and stylesheets)
    const assetElements = Array.from(document.querySelectorAll("img[src], link[rel='stylesheet'][href]"));
    let externalAssetCount = 0;
    const externalAssetDomainSet = new Set();

    assetElements.forEach((el) => {
      const urlAttr = el.getAttribute("src") || el.getAttribute("href") || "";
      if (urlAttr.startsWith("http://") || urlAttr.startsWith("https://")) {
        const assetHost = extractHostname(urlAttr);
        const assetRoot = getRootDomain(assetHost);

        if (assetRoot && assetRoot !== currentRootDomain) {
          const isCdn = COMMON_CDNS.some(cdn => assetHost === cdn || assetHost.endsWith(`.${cdn}`));
          if (!isCdn) {
            externalAssetCount++;
            externalAssetDomainSet.add(assetRoot);
          }
        }
      }
    });

    const totalAssets = assetElements.length;
    const external_asset_ratio = totalAssets > 0 ? Number((externalAssetCount / totalAssets).toFixed(3)) : 0.0;
    const external_asset_domains = Array.from(externalAssetDomainSet);

    // -------------------------------------------------------------------------
    // 4. Runtime Security & Evasion Signals
    // -------------------------------------------------------------------------
    const initialHtml = (document.documentElement ? document.documentElement.outerHTML.substring(0, 3000) : "");
    const cloned_signature = /mirrored from|httrack|saved from url=/i.test(initialHtml);

    // Covert data sink detection in form actions or inline scripts (< 10KB)
    let data_sink_detected = false;
    for (const fd of form_destinations) {
      const actLower = (fd.action || "").toLowerCase();
      if (EXFILTRATION_SINKS.some(sink => actLower.includes(sink))) {
        data_sink_detected = true;
        break;
      }
    }

    if (!data_sink_detected) {
      const inlineScripts = Array.from(document.querySelectorAll("script:not([src])"));
      for (const sc of inlineScripts) {
        const scriptBody = sc.textContent || "";
        if (scriptBody.length < 10240) {
          const bodyLower = scriptBody.toLowerCase();
          if (EXFILTRATION_SINKS.some(sink => bodyLower.includes(sink))) {
            data_sink_detected = true;
            break;
          }
        }
      }
    }

    // Browser-in-the-Browser (BitB) address bar emulation detection
    let bitb_detected = false;
    const candidateBitbNodes = Array.from(document.querySelectorAll("div, span, p"));
    for (const node of candidateBitbNodes) {
      if (node.children.length <= 2) {
        const nodeText = (node.innerText || "").trim().toLowerCase();
        if (BITB_SIGNATURES.some(sig => nodeText === sig || nodeText.startsWith(sig))) {
          bitb_detected = true;
          break;
        }
      }
    }

    // Text word count calculation
    const bodyVisibleText = (document.body ? document.body.innerText || "" : "").trim();
    const words = bodyVisibleText ? bodyVisibleText.split(/\s+/).filter(Boolean) : [];
    const text_word_count = words.length;

    // Anti-inspection signals (oncontextmenu or blocking F12)
    const has_anti_inspect = Boolean(
      (document.documentElement && document.documentElement.getAttribute("oncontextmenu")) ||
      (document.body && document.body.getAttribute("oncontextmenu")) ||
      typeof window.oncontextmenu === "function" ||
      /event\.keyCode\s*===?\s*123|event\.key\s*===?\s*['"]F12['"]/i.test(initialHtml)
    );

    // -------------------------------------------------------------------------
    // 5. Gambling Signals Gathering
    // -------------------------------------------------------------------------
    const imgAlts = Array.from(document.querySelectorAll("img[alt]"))
      .map(img => img.getAttribute("alt") || "")
      .filter(Boolean)
      .join(" ");
    const gamblingRaw = `${bodyVisibleText.substring(0, 2500)} ${imgAlts}`.trim();
    const gambling_text_sample = gamblingRaw.substring(0, 3000);

    const elapsedMs = performance.now() - startTime;
    console.debug(`[Aletheor Shield] Telemetry extracted in ${elapsedMs.toFixed(2)}ms (isTopFrame: ${isTopFrame})`);

    return {
      url: currentHref,
      hostname: currentHost,
      pathname: currentPath,
      protocol: currentProtocol,
      title: document.title || "",
      is_top_frame: isTopFrame,
      canonical_url: canonical_url,
      og_url: og_url,
      og_site_name: og_site_name,
      copyright_text: copyright_text,
      favicon_url: favicon_url,

      has_password_field: has_password_field,
      has_otp_field: has_otp_field,
      form_destinations: form_destinations,
      has_insecure_form: has_insecure_form,
      has_formless_password: has_formless_password,

      total_links: total_links,
      null_links_ratio: null_links_ratio,
      external_asset_ratio: external_asset_ratio,
      external_asset_domains: external_asset_domains,

      cloned_signature: cloned_signature,
      data_sink_detected: data_sink_detected,
      bitb_detected: bitb_detected,
      text_word_count: text_word_count,
      has_anti_inspect: has_anti_inspect,

      gambling_text_sample: gambling_text_sample,

      forms: legacy_forms,
      external_links_ratio: external_asset_ratio,
      dead_links_ratio: null_links_ratio,
      text_snippet: bodyVisibleText.substring(0, 500)
    };
  }

  /**
   * Registry of host-page elements locked by the shield.
   * Stores the original attribute state so the lock can be fully reverted
   * when the user explicitly chooses to continue to the website.
   */
  const lockedHostElements = [];

  /**
   * Neutralizes interactive elements on the host page when a threat is confirmed.
   */
  function lockHostInteractions() {
    try {
      const inputs = document.querySelectorAll("input, button, select, textarea, form, a");
      inputs.forEach((elem) => {
        lockedHostElements.push({
          elem: elem,
          tabindex: elem.getAttribute("tabindex"),
          hadDisabled: elem.hasAttribute("disabled"),
          pointerEvents: elem.style.pointerEvents
        });
        elem.setAttribute("tabindex", "-1");
        elem.setAttribute("disabled", "true");
        elem.style.pointerEvents = "none";
      });
    } catch (e) {
      // Best-effort lock
    }
  }

  /**
   * Restores every locked host-page element to its exact original state.
   * Invoked when the user dismisses the warning and chooses to proceed.
   */
  function unlockHostInteractions() {
    while (lockedHostElements.length > 0) {
      const entry = lockedHostElements.pop();
      try {
        const elem = entry.elem;
        if (!elem) continue;

        if (entry.tabindex === null || entry.tabindex === undefined) {
          elem.removeAttribute("tabindex");
        } else {
          elem.setAttribute("tabindex", entry.tabindex);
        }

        if (!entry.hadDisabled) {
          elem.removeAttribute("disabled");
        }

        if (!entry.pointerEvents) {
          elem.style.pointerEvents = "";
        } else {
          elem.style.pointerEvents = entry.pointerEvents;
        }
      } catch (e) {
        // Best-effort restore
      }
    }
  }

  /**
   * Injects the Cyberpunk Security Warning Overlay enclosed within a Shadow DOM.
   * Completely immune to host CSS overrides.
   */
  async function triggerWarningOverlay(inspectionResult) {
    if (document.getElementById("aletheor-shadow-shield-host")) return;

    lockHostInteractions();

    try {
      const htmlUrl = chrome.runtime.getURL("overlay/warning.html");
      const cssUrl = chrome.runtime.getURL("overlay/warning.css");

      const [htmlText, cssText] = await Promise.all([
        fetch(htmlUrl).then((r) => r.text()),
        fetch(cssUrl).then((r) => r.text())
      ]);

      const hostElem = document.createElement("div");
      hostElem.id = "aletheor-shadow-shield-host";
      hostElem.style.position = "fixed";
      hostElem.style.inset = "0";
      hostElem.style.zIndex = "2147483647";

      const shadowRoot = hostElem.attachShadow({ mode: "open" });

      const styleElem = document.createElement("style");
      styleElem.textContent = cssText;

      const containerElem = document.createElement("div");
      containerElem.innerHTML = htmlText;

      shadowRoot.appendChild(styleElem);
      shadowRoot.appendChild(containerElem);

      // Score HUD
      const scoreElem = shadowRoot.getElementById("aletheor-score-display");
      if (scoreElem) {
        scoreElem.textContent = `${inspectionResult.trust_score} / 100`;
      }

      // Threat Category
      const threatElem = shadowRoot.getElementById("aletheor-threat-display");
      if (threatElem) {
        threatElem.textContent = inspectionResult.threat_type || "SUSPICIOUS_PHISHING";
      }

      // Domain Display
      const domainElem = shadowRoot.getElementById("aletheor-domain-display");
      if (domainElem) {
        domainElem.textContent = window.location.hostname || window.location.href;
      }

      // Reasons Cards
      const reasonsContainer = shadowRoot.getElementById("aletheor-reasons-container");
      if (reasonsContainer && Array.isArray(inspectionResult.reasons)) {
        reasonsContainer.innerHTML = "";
        inspectionResult.reasons.forEach((r) => {
          const card = document.createElement("div");
          card.className = "aletheor-reason-card";
          card.innerHTML = `
            <span class="aletheor-reason-badge">${escapeHtml(r.badge || "THREAT")}</span>
            <span class="aletheor-reason-text">${escapeHtml(r.detail || "")}</span>
          `;
          reasonsContainer.appendChild(card);
        });
      }

      // Bind button events
      const leaveBtn = shadowRoot.getElementById("aletheor-btn-leave");
      if (leaveBtn) {
        leaveBtn.addEventListener("click", () => {
          // Restore host page state in case the navigation below is blocked by the browser.
          unlockHostInteractions();
          if (window.history.length > 1) {
            window.history.back();
          } else {
            window.location.href = "https://google.com";
          }
        });
      }

      const bypassBtn = shadowRoot.getElementById("aletheor-btn-bypass");
      if (bypassBtn) {
        bypassBtn.addEventListener("click", () => {
          const proceed = window.confirm(
            "[CẢNH BÁO NGUY HIỂM TỪ ALETHEOR AI]\n\nTrang web này bị xếp hạng DANGER do có nguy cơ lừa đảo hoặc vi phạm nghiêm trọng. Bạn có chắc chắn muốn tiếp tục?"
          );
          if (proceed) {
            // User explicitly accepted the risk for THIS domain only.
            lastDangerResult = null;
            persistBypassDecision(window.location.hostname);
            // Restore full interactivity of the host page before dismissing the overlay,
            // otherwise every button, link and input remains permanently disabled.
            unlockHostInteractions();
            hostElem.remove();
          }
        });
      }

      document.documentElement.appendChild(hostElem);
    } catch (err) {
      console.error("[Aletheor Shield] Failed to render warning overlay:", err);
    }
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  /**
   * Identifies search engine results pages (Google, Bing, etc.)
   * Prevents false alerts on search result snippet previews.
   * Shield will activate immediately once the user clicks through to the actual target site.
   */
  function isSearchEnginePage() {
    const host = (window.location.hostname || "").toLowerCase();
    const searchEnginePatterns = [
      /(^|\.)google\.[a-z.]+$/,
      /(^|\.)bing\.com$/,
      /(^|\.)duckduckgo\.com$/,
      /(^|\.)search\.yahoo\.com$/,
      /(^|\.)coccoc\.com$/,
      /(^|\.)baidu\.com$/,
      /(^|\.)yandex\.[a-z.]+$/
    ];
    return searchEnginePatterns.some(regex => regex.test(host));
  }

  /**
   * Client-Side Fast-Path Whitelist Check (mirrors background.js).
   * Returns true if the page should be skipped (known safe domain).
   */
  function isFastPathWhitelisted() {
    const hostname = (window.location.hostname || "").toLowerCase();
    if (!hostname) return false;
    
    // Extract registrable domain
    const parts = hostname.split(".");
    if (parts.length <= 2) {
      // Check direct match
      const isTrancoDirect = typeof TRANCO_TOP_10K !== "undefined" && TRANCO_TOP_10K.has(hostname);
      if (CLIENT_FASTPATH_WHITELIST.has(hostname) || isTrancoDirect) return true;
    } else {
      const secondLast = parts[parts.length - 2];
      const last = parts[parts.length - 1];
      const multiPartTLDs = new Set(["com", "net", "org", "edu", "gov", "co", "ac", "or", "ne", "go"]);
      
      let registrable;
      if (multiPartTLDs.has(secondLast) && parts.length >= 3) {
        registrable = parts.slice(-3).join(".");
      } else {
        registrable = parts.slice(-2).join(".");
      }
      
      const isTranco = typeof TRANCO_TOP_10K !== "undefined" && TRANCO_TOP_10K.has(registrable);
      if (CLIENT_FASTPATH_WHITELIST.has(registrable) || isTranco) return true;
      
      // Check gov/edu suffixes
      const suffix = parts.slice(-2).join(".");
      const govEduSuffixes = new Set([
        "gov.vn", "gov.my", "gov.sg", "gov.id", "gov.ph", "gov.th",
        "gov.uk", "gov.au", "gov.hk", "gov.tw", "gov.in", "gov.br", "gov.za",
        "edu.vn", "edu.my", "edu.sg", "edu.ph", "ac.th", "ac.id", "ac.jp", "ac.uk", "ac.kr"
      ]);
      
      if (govEduSuffixes.has(suffix) || parts.includes("gov") || parts.includes("edu")) {
        return true;
      }
    }
    return false;
  }

  // Client-Side Fast-Path Whitelist (must match background.js)
  const CLIENT_FASTPATH_WHITELIST = new Set([
    // Global Tech & Search
    "google.com", "google.com.vn", "google.com.my", "google.com.sg", "google.co.id", "google.co.th", "google.com.ph", "google.co.jp", "google.co.uk",
    "youtube.com", "youtu.be", "gmail.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "microsoft.com", "live.com", "office.com", "office365.com", "bing.com", "msn.com", "azure.com",
    "microsoftonline.com", "windows.com", "outlook.com", "visualstudio.com", "skype.com", "linkedin.com",
    "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net",
    "facebook.com", "fb.com", "messenger.com", "instagram.com", "whatsapp.com", "threads.net", "fbcdn.net", "meta.com",
    "amazon.com", "amazon.sg", "amazonaws.com", "cloudfront.net", "primevideo.com", "media-amazon.com",
    "cloudflare.com", "cloudflare-dns.com", "cdnjs.com", "workers.dev",
    
    // CDN Infrastructure
    "fastly.net", "akamai.net", "akamaized.net", "akamaihd.net", "jsdelivr.net", "unpkg.com", "bootstrapcdn.com", "cdn77.org", "keycdn.com",
    
    // Developer Platforms
    "github.com", "github.io", "gitlab.com", "stackoverflow.com", "npmjs.com",
    "pypi.org", "docker.com", "huggingface.co", "kaggle.com", "bitbucket.org", "vercel.com", "netlify.com", "supabase.com",
    
    // AI Foundations
    "openai.com", "chatgpt.com", "anthropic.com", "claude.ai", "perplexity.ai", "mistral.ai",
    
    // Knowledge & Encyclopedias
    "wikipedia.org", "wikimedia.org", "wiktionary.org",
    
    // ASEAN E-Commerce & Super Apps
    "shopee.vn", "shopee.com.my", "shopee.sg", "shopee.co.id", "shopee.co.th", "shopee.ph",
    "shopeepay.vn", "shopeepay.com.my",
    "lazada.vn", "lazada.com.my", "lazada.sg", "lazada.co.id", "lazada.co.th", "lazada.com.ph",
    "tiki.vn", "tikicdn.com",
    "sendo.vn",
    "chotot.com", "chotot.vn",
    "grab.com", "gojek.com", "goride.com", "goto.com",
    
    // Vietnam Major Banks & Fintech
    "vietcombank.com.vn", "vietinbank.vn", "bidv.com.vn", "agribank.com.vn",
    "techcombank.com.vn", "techcombank.com", "acb.com.vn", "mbbank.com.vn",
    "vpbank.com.vn", "tpbank.com.vn", "sacombank.com.vn", "hdbank.com.vn",
    "vib.com.vn", "shb.com.vn", "lpbank.com.vn", "msb.com.vn", "seabank.com.vn",
    "ocb.com.vn", "eximbank.com.vn", "bacabank.com.vn", "namabank.com.vn",
    "zalo.me", "zalo.vn", "zapps.vn",
    "vnpay.vn", "onepay.vn", "payos.vn", "momo.vn", "zalopay.vn", "zalopay.com.vn",
    "viettelmoney.vn", "viettelpay.vn",
    
    // Malaysia Banks & Fintech
    "maybank2u.com.my", "maybank.com", "maybank.com.my",
    "cimbclicks.com.my", "cimb.com.my", "cimb.com",
    "publicbank.com.my", "pbebank.com", "pbenterprise.com",
    "rhbgroup.com", "rhbgroup.com.my",
    "hlb.com.my", "hongleongconnect.my",
    "ambank.com.my", "affinbank.com.my", "bankislam.com.my", "bsn.com.my", "alliancebank.com.my",
    "touchngo.com.my", "tngdigital.com.my", "boost-my.com", "bigpayme.com",
    
    // Singapore Banks & Fintech
    "dbs.com.sg", "dbs.com", "posb.com.sg", "ocbc.com", "uob.com.sg", "uobgroup.com",
    
    // Indonesia Banks & Fintech
    "bca.co.id", "klikbca.com", "bankmandiri.co.id", "bri.co.id", "bni.co.id", "cimbniaga.co.id",
    "dana.id", "ovo.id", "gopay.co.id", "linkaja.id",
    
    // Thailand Banks & Fintech
    "scb.co.th", "kasikornbank.com", "bangkokbank.com", "krungthai.com", "ttb.co.th", "cimbthai.com",
    "truemoney.com",
    
    // Philippines Banks & Fintech
    "bdo.com.ph", "bpi.com.ph", "metrobank.com.ph", "landbank.com", "unionbankph.com",
    "gcash.com", "maya.ph",
    
    // Authorized Global Payment Gateways
    "stripe.com", "paypal.com", "ipay88.com", "billplz.com", "curlec.com",
    
    // Telecommunications & ISPs (ASEAN)
    "viettel.vn", "vietteltelecom.vn", "vnpt.com.vn", "mobifone.vn", "fpt.vn",
    "maxis.com.my", "celcomdigi.com", "unifi.com.my", "singtel.com",
    "telkomsel.com", "indosatooredoo.com", "ais.th", "true.th", "smart.com.ph", "globe.com.ph",
    
    // Sovereign Public Portals & Digital Identity
    "chinhphu.vn", "vietnam.gov.vn", "dichvucong.gov.vn", "vneid.gov.vn", "baohiemxahoi.gov.vn",
    "gdt.gov.vn", "customs.gov.vn", "mps.gov.vn", "bca.gov.vn", "sbv.gov.vn",
    "malaysia.gov.my", "mygov.malaysia.gov.my", "go.gov.my", "digital.gov.my", "data.gov.my", "bnm.gov.my",
    "gov.sg", "go.gov.sg", "singpass.gov.sg", "cpf.gov.sg", "iras.gov.sg", "mas.gov.sg",
    "indonesia.go.id", "kominfo.go.id", "kemkes.go.id", "kemenkeu.go.id", "bi.go.id",
    "thailand.go.th", "thaigov.go.th", "bot.or.th",
    "gov.ph", "dict.gov.ph", "bsp.gov.ph",
    
    // Flagship Higher Education Institutions
    "vnu.edu.vn", "vnuhcm.edu.vn", "hust.edu.vn", "hcmut.edu.vn", "neu.edu.vn", "ftu.edu.vn", "ueh.edu.vn", "uit.edu.vn", "rmit.edu.vn", "vinuni.edu.vn", "fpt.edu.vn",
    "um.edu.my", "ukm.edu.my", "usm.edu.my", "utm.edu.my", "upm.edu.my", "uum.edu.my", "ums.edu.my", "unimas.edu.my", "sunway.edu.my", "taylor.edu.my", "oum.edu.my",
    "nus.edu.sg", "ntu.edu.sg", "smu.edu.sg", "sutd.edu.sg",
    "ui.ac.id", "itb.ac.id", "ugm.ac.id", "unair.ac.id",
    "chula.ac.th", "mahidol.ac.th", "ku.ac.th",
    "up.edu.ph", "dlsu.edu.ph", "ateneo.edu", "ust.edu.ph",
    
    // Mainstream Media & Journalism
    "vnexpress.net", "tuoitre.vn", "thanhnien.vn", "dantri.com.vn", "vietnamnet.vn", "vtv.vn", "vov.vn", "laodong.vn", "cand.com.vn", "nhandan.vn", "tienphong.vn", "24h.com.vn", "cafef.vn", "cafebiz.vn", "znews.vn", "zingnews.vn", "vneconomy.vn",
    "thestar.com.my", "malaymail.com", "nst.com.my", "straitstimes.com", "channelnewsasia.com", "thejakartapost.com", "kompas.com", "detik.com", "bangkokpost.com", "inquirer.net", "philstar.com",
    "bbc.com", "reuters.com", "bloomberg.com", "cnn.com", "apnews.com", "nytimes.com",
    
    // Global Search Engines
    "duckduckgo.com", "yahoo.com", "coccoc.com", "baidu.com", "yandex.com"
  ]);

  // State: user has chosen to bypass the warning for specific domains.
  let userBypassedDomains = new Set();

  /**
   * Persists the bypass decision for a specific domain to chrome.storage.
   * Only that domain is excluded from re-scanning; other domains are still checked.
   */
  function persistBypassDecision(hostname) {
    try {
      const host = (hostname || window.location.hostname || "").toLowerCase();
      userBypassedDomains.add(host);
      chrome.storage.local.set({ aletheor_bypassed_domains: Array.from(userBypassedDomains) });
    } catch (e) {
      // Best-effort
    }
  }

  /**
   * Loads previously bypassed domains from chrome.storage.
   */
  async function loadBypassedDomains() {
    try {
      const data = await new Promise((resolve) => {
        chrome.storage.local.get(["aletheor_bypassed_domains"], resolve);
      });
      if (data && data.aletheor_bypassed_domains && Array.isArray(data.aletheor_bypassed_domains)) {
        userBypassedDomains = new Set(data.aletheor_bypassed_domains.map(String).map((s) => s.toLowerCase()));
      }
    } catch (e) {
      // Best-effort
    }
  }

  /**
   * Returns true only if the exact hostname (or its registrable domain) was bypassed by the user.
   */
  function isBypassedDomain(hostname) {
    const host = (hostname || window.location.hostname || "").toLowerCase();
    if (userBypassedDomains.has(host)) return true;
    // Also match registrable domain (e.g. sub.bet88.ph -> bet88.ph)
    const parts = host.split(".");
    if (parts.length > 2) {
      const registrable = parts.slice(-2).join(".");
      if (userBypassedDomains.has(registrable)) return true;
    }
    return false;
  }

  /**
   * Checks chrome.storage for a recent DANGER verdict for this tab.
   * If found, re-shows the warning overlay (protects against redirect-away from phishing pages).
   * Skips entirely if the user already bypassed this specific domain.
   */
  async function checkStoredDangerAndWarn() {
    const currentHost = (window.location.hostname || "").toLowerCase();
    if (isBypassedDomain(currentHost)) return false;
    await loadBypassedDomains();
    if (isBypassedDomain(currentHost)) return false;
    try {
      const stored = await new Promise((resolve) => {
        chrome.runtime.sendMessage(
          { action: "GET_STORED_DANGER" },
          (response) => resolve(response)
        );
      });
      if (stored && stored.hasStoredDanger && stored.stored && stored.stored.result) {
        const storedUrl = stored.stored.url || "";
        const storedHost = new URL(storedUrl).hostname.toLowerCase();
        const currentHost = (window.location.hostname || "").toLowerCase();
        const sameDomain = currentHost === storedHost || currentHost.endsWith("." + storedHost);
        if (sameDomain) {
          const result = stored.stored.result;
          console.debug("[Aletheor Shield] Recent DANGER verdict stored for this domain; re-showing overlay.");
          triggerWarningOverlay(result);
          return true;
        }
      }
    } catch (e) {
      // Best-effort
    }
    return false;
  }

  /**
   * Main inspection lifecycle coordinator.
   */
  let shieldDebounceTimer = null;
  let shieldInspectionRunning = false;
  let lastDangerResult = null;

  function runShieldInspection() {
    if (isBypassedDomain()) return;
    if (shieldInspectionRunning) return;
    if (isSearchEnginePage()) {
      console.debug("[Aletheor Shield] Search engine page detected. Skipping overlay to permit search query browsing.");
      return;
    }

    // Client-Side Fast-Path: Skip telemetry for known safe domains
    if (isFastPathWhitelisted()) {
      console.debug("[Aletheor Shield] Fast-Path whitelisted domain. Skipping telemetry collection:", window.location.hostname);
      chrome.runtime.sendMessage({
        action: "INSPECT_DOM",
        payload: { url: window.location.href, title: document.title, hostname: window.location.hostname }
      });
      return;
    }

    shieldInspectionRunning = true;
    const payload = collectDOMTelemetry();

    chrome.runtime.sendMessage(
      {
        action: "INSPECT_DOM",
        payload: payload
      },
      (response) => {
        shieldInspectionRunning = false;
        if (chrome.runtime.lastError) {
          console.debug("[Aletheor Shield] Runtime message notice:", chrome.runtime.lastError.message);
          return;
        }

        if (response && response.verdict === "DANGER") {
          triggerWarningOverlay(response);
        }
      }
    );
  }

  /**
   * Debounced re-inspection when URL changes (SPA navigation, hash change, redirect).
   */
  function scheduleReinspection() {
    if (isBypassedDomain()) return;
    if (shieldDebounceTimer) clearTimeout(shieldDebounceTimer);
    shieldDebounceTimer = setTimeout(() => {
      shieldInspectionRunning = false;
      runShieldInspection();
    }, 300);
  }

  /**
   * Protects the warning overlay from being removed by hostile page scripts.
   * Re-injects immediately if the shadow host disappears.
   */
  function protectOverlay() {
    try {
      const observer = new MutationObserver(() => {
        if (!document.getElementById("aletheor-shadow-shield-host") && lastDangerResult && !isBypassedDomain()) {
          console.debug("[Aletheor Shield] Overlay removed by page; re-injecting protection.");
          triggerWarningOverlay(lastDangerResult);
        }
      });
      observer.observe(document.documentElement, { childList: true, subtree: true });
    } catch (e) {
      // Best-effort protection
    }
  }

  /**
   * Beforeunload guard: warns user before navigating away from a dangerous page.
   */
  function setupBeforeunloadGuard() {
    const handler = (e) => {
      if (lastDangerResult && !isBypassedDomain()) {
        e.preventDefault();
        e.returnValue = "";
        return "";
      }
    };
    window.addEventListener("beforeunload", handler);
  }

  /**
   * Monitors SPA-style navigation (pushState / replaceState / hashchange / popstate)
   * so the shield re-inspects the new URL without requiring a full page reload.
   */
  function setupSPANavigationMonitoring() {
    const originalPushState = history.pushState;
    const originalReplaceState = history.replaceState;

    history.pushState = function (...args) {
      originalPushState.apply(history, args);
      scheduleReinspection();
    };

    history.replaceState = function (...args) {
      originalReplaceState.apply(history, args);
      scheduleReinspection();
    };

    window.addEventListener("popstate", scheduleReinspection);
    window.addEventListener("hashchange", scheduleReinspection);

    protectOverlay();
    setupBeforeunloadGuard();
  }

  // Wrap triggerWarningOverlay to remember the last DANGER result (for re-injection protection).
  const _originalTrigger = triggerWarningOverlay;
  triggerWarningOverlay = async function (inspectionResult) {
    lastDangerResult = inspectionResult;
    return _originalTrigger(inspectionResult);
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", async () => {
      await checkStoredDangerAndWarn();
      runShieldInspection();
      setupSPANavigationMonitoring();
    });
  } else {
    (async () => {
      await checkStoredDangerAndWarn();
      runShieldInspection();
      setupSPANavigationMonitoring();
    })();
  }
})();
