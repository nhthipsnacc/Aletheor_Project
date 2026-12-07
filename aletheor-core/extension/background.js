/**
 * ### File: extension/background.js
 * ALETHEOR AI - Service Worker / Central Coordinator
 * Manages communication between Content Scripts, Chrome Storage, Action Badges,
 * and the FastAPI Core Backend.
 * Includes Client-Side Fast-Path Engine (modeled after Kaspersky KSN Top-Sites Whitelist)
 * for sub-millisecond response on known safe domains.
 */

try {
  importScripts("top_10k_whitelist.js");
} catch (e) {
  console.debug("[Aletheor Shield] Notice: top_10k_whitelist.js not imported in worker:", e);
}

const BACKEND_ENDPOINT = "http://127.0.0.1:8000/api/v1/inspect/dom";
const REQUEST_TIMEOUT_MS = 3000;
const CACHE_TTL_MS = 300000; // 5 minutes

// Local in-memory cache for fast tab resolution
const tabResultCache = new Map();
const inspectionCache = new Map(); // URL -> {result, expiry}

/**
 * Client-Side Fast-Path Whitelist (Kaspersky KSN-style).
 * Registrable domains that get instant SAFE verdict without backend call.
 * Covers: Global Tech, Search, Social, E-commerce (ASEAN), Payments, Media, Gov, Edu, Dev platforms.
 */
const FASTPATH_WHITELIST = new Set([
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

// Common CDN domains for external asset exemption
const COMMON_CDNS = new Set([
  "cloudflare.com", "googleapis.com", "gstatic.com", "jsdelivr.net",
  "unpkg.com", "akamaized.net", "fbcdn.net", "cdnjs.cloudflare.com",
  "fastly.net", "bootstrapcdn.com"
]);

// Hard domain blacklist: any hostname containing one of these substrings is blocked instantly
const HARD_DOMAIN_BLACKLIST = [
  "bet88.ph",
  "bet88",
];

function isHardBlacklisted(hostname) {
  const h = (hostname || "").toLowerCase();
  return HARD_DOMAIN_BLACKLIST.some(bad => bad && h.includes(bad));
}

/**
 * Extracts registrable domain from URL/hostname.
 */
function getRegistrableDomain(urlOrHost) {
  try {
    let raw = (urlOrHost || "").toLowerCase().trim();
    if (!raw) return "";
    if (raw.includes("://")) raw = raw.split("://", 1)[1];
    raw = raw.split("/")[0].split("?")[0].split("#")[0];
    const host = raw.split("@").pop().split(":")[0];
    if (host.startsWith("[")) return "";
    
    // Simple registrable domain extraction (works for most cases)
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    
    // Handle common multi-part TLDs
    const secondLast = parts[parts.length - 2];
    const last = parts[parts.length - 1];
    const multiPartTLDs = new Set(["com", "net", "org", "edu", "gov", "co", "ac", "or", "ne", "go"]);
    
    if (multiPartTLDs.has(secondLast) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  } catch (e) {
    return "";
  }
}

/**
 * Fast-Path Check: Returns instant SAFE result if URL matches whitelist.
 * Returns null if not in whitelist (needs backend inspection).
 */
function fastPathCheck(url) {
  const registrable = getRegistrableDomain(url);
  if (!registrable) return null;

  // Hard domain blacklist — block instantly regardless of whitelist
  if (isHardBlacklisted(registrable)) {
    return {
      verdict: "DANGER",
      trust_score: 5,
      threat_type: "HARD_DOMAIN_BLACKLIST",
      reasons: [{
        badge: "HARD_DOMAIN_BLACKLIST",
        detail: `'${registrable}' nằm trong danh sách đen cấm truy cập tuyệt đối. Hệ thống Aletheor AI chặn hoàn toàn truy cập.`
      }],
      recommended_action: "RỜI KHỎI TRANG NGAY LẬP TỨC. Tên miền này bị cấm truy cập theo quy định bảo mật của hệ thống."
    };
  }

  // Direct match against curated list or Tranco Top 10K
  const isTrancoTop10k = typeof TRANCO_TOP_10K !== "undefined" && TRANCO_TOP_10K.has(registrable);
  if (FASTPATH_WHITELIST.has(registrable) || isTrancoTop10k) {
    return {
      verdict: "SAFE",
      trust_score: 95,
      threat_type: "NONE",
      reasons: [{
        badge: isTrancoTop10k ? "TRANCO_TOP_10K_FASTPATH" : "CLIENT_FASTPATH_EXEMPTION",
        detail: `'${registrable}' thuộc danh mục tên miền uy tín hàng đầu được bảo vệ bởi Client Fast-Path. Kiểm tra tức thì (0ms).`
      }],
      recommended_action: "Trang web thuộc hạ tầng uy tín toàn cầu/ASEAN. Được thông qua tức thì bằng Client-Side Fast-Path Engine."
    };
  }
  
  // Check gov/edu suffixes
  const suffixParts = registrable.split(".");
  const suffix = suffixParts.slice(-2).join(".");
  const govEduSuffixes = new Set([
    "gov.vn", "gov.my", "gov.sg", "gov.id", "gov.ph", "gov.th",
    "gov.uk", "gov.au", "gov.hk", "gov.tw", "gov.in", "gov.br", "gov.za",
    "edu.vn", "edu.my", "edu.sg", "edu.ph", "ac.th", "ac.id", "ac.jp", "ac.uk", "ac.kr"
  ]);
  
  if (govEduSuffixes.has(suffix) || suffixParts.includes("gov") || suffixParts.includes("edu")) {
    return {
      verdict: "SAFE",
      trust_score: 95,
      threat_type: "NONE",
      reasons: [{
        badge: "CLIENT_FASTPATH_INSTITUTIONAL",
        detail: `'${registrable}' thuộc không gian tên miền chính phủ/giáo dục (.${suffix}). Kiểm tra tức thì bằng Fast-Path.`
      }],
      recommended_action: "Trang web thuộc cơ quan chính phủ hoặc trường học uy tín. Được thông qua tức thì."
    };
  }
  
  return null;
}

/**
 * Get cached inspection result if valid.
 */
function getCachedInspection(url) {
  const cached = inspectionCache.get(url);
  if (cached && Date.now() < cached.expiry) {
    return cached.result;
  }
  if (cached) {
    inspectionCache.delete(url);
  }
  return null;
}

/**
 * Cache inspection result.
 */
function setCachedInspection(url, result) {
  inspectionCache.set(url, {
    result: result,
    expiry: Date.now() + CACHE_TTL_MS
  });
  
  // Limit cache size
  if (inspectionCache.size > 500) {
    const firstKey = inspectionCache.keys().next().value;
    inspectionCache.delete(firstKey);
  }
}

/**
 * Updates extension icon badge based on the security verdict.
 */
function updateExtensionBadge(tabId, verdict, trustScore) {
  if (!chrome.action) return;

  if (verdict === "DANGER") {
    chrome.action.setBadgeText({ tabId, text: "!" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#FF1744" }); // Crimson Neon Red
  } else if (verdict === "WARNING") {
    chrome.action.setBadgeText({ tabId, text: "?" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#FF9100" }); // Amber Alert
  } else {
    chrome.action.setBadgeText({ tabId, text: "✓" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#00E676" }); // Emerald Safe
  }
}

/**
 * Sends DOM inspection payload to the FastAPI backend with timeout & fail-safe fallback.
 */
async function callBackendInspection(payload) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(BACKEND_ENDPOINT, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });

    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`Backend returned HTTP status ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    clearTimeout(timeoutId);
    console.warn("[Aletheor Shield] Backend inspection failed or timed out:", error.message);

    // Fail-safe graceful offline fallback
    return {
      verdict: "WARNING",
      trust_score: 50,
      threat_type: "BACKEND_UNAVAILABLE",
      reasons: [
        {
          badge: "OFFLINE_FALLBACK",
          detail: "Không thể kết nối tới Backend Aletheor Core (Port 8000). Đang hoạt động ở chế độ bảo vệ tối thiểu."
        }
      ],
      recommended_action: "Hãy chắc chắn rằng backend Python FastAPI (main.py) đang chạy trên máy của bạn."
    };
  }
}

// -----------------------------------------------------------------------------
// Message Listener
// -----------------------------------------------------------------------------
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const tabId = sender.tab ? sender.tab.id : null;

  if (message.action === "INSPECT_DOM") {
    (async () => {
      const payload = message.payload;
      const url = payload.url;

      // --- TIER 0: Client-Side Fast-Path (Sub-millisecond) ---
      const fastPathResult = fastPathCheck(url);
      if (fastPathResult) {
        console.debug("[Aletheor Shield] Fast-Path hit:", url);
        
        if (tabId) {
          tabResultCache.set(tabId, {
            url: payload.url,
            title: payload.title,
            result: fastPathResult,
            timestamp: Date.now()
          });

          chrome.storage.local.set({
            [`tab_${tabId}`]: {
              url: payload.url,
              title: payload.title,
              result: fastPathResult,
              timestamp: Date.now()
            }
          });

          updateExtensionBadge(tabId, fastPathResult.verdict, fastPathResult.trust_score);
        }

        sendResponse(fastPathResult);
        return;
      }

      // --- TIER 1: Local Cache Check ---
      const cachedResult = getCachedInspection(url);
      if (cachedResult) {
        console.debug("[Aletheor Shield] Local cache hit:", url);
        
        if (tabId) {
          tabResultCache.set(tabId, {
            url: payload.url,
            title: payload.title,
            result: cachedResult,
            timestamp: Date.now()
          });

          chrome.storage.local.set({
            [`tab_${tabId}`]: {
              url: payload.url,
              title: payload.title,
              result: cachedResult,
              timestamp: Date.now()
            }
          });

          updateExtensionBadge(tabId, cachedResult.verdict, cachedResult.trust_score);
        }

        sendResponse(cachedResult);
        return;
      }

      // --- TIER 2: Backend Inspection ---
      const result = await callBackendInspection(payload);

      // Cache the result
      setCachedInspection(url, result);

      if (tabId) {
        tabResultCache.set(tabId, {
          url: payload.url,
          title: payload.title,
          result: result,
          timestamp: Date.now()
        });

        // Save to chrome storage for popup access
        chrome.storage.local.set({
          [`tab_${tabId}`]: {
            url: payload.url,
            title: payload.title,
            result: result,
            timestamp: Date.now()
          }
        });

        updateExtensionBadge(tabId, result.verdict, result.trust_score);
      }

      sendResponse(result);
    })();

    return true; // Keep message channel open for asynchronous response
  }

  if (message.action === "GET_LATEST_RESULT") {
    const targetTabId = message.tabId || tabId;
    if (targetTabId && tabResultCache.has(targetTabId)) {
      sendResponse(tabResultCache.get(targetTabId));
    } else {
      // Fallback: check chrome.storage.local
      chrome.storage.local.get([`tab_${targetTabId}`], (data) => {
        sendResponse(data[`tab_${targetTabId}`] || null);
      });
      return true;
    }
  }

  if (message.action === "GET_STORED_DANGER") {
    const targetTabId = message.tabId || tabId;
    chrome.storage.local.get([`tab_${targetTabId}`], (data) => {
      const stored = data[`tab_${targetTabId}`];
      if (stored && stored.result && stored.result.verdict === "DANGER") {
        const age = Date.now() - stored.timestamp;
        if (age < 600000) { // 10 minutes
          sendResponse({ hasStoredDanger: true, stored });
        } else {
          sendResponse({ hasStoredDanger: false });
        }
      } else {
        sendResponse({ hasStoredDanger: false });
      }
    });
    return true;
  }
});

// Clean up tab cache when tab is closed
chrome.tabs.onRemoved.addListener((tabId) => {
  tabResultCache.delete(tabId);
  chrome.storage.local.remove([`tab_${tabId}`]);
});
