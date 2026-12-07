/**
 * ### File: extension/popup/popup.js
 * ALETHEOR AI SHIELD — Popup Controller Logic
 * Renders real-time telemetry, Trust Score Radial Gauge, 4-Tier Security Matrix,
 * and Explainable AI (XAI) Diagnostic Badges.
 * Seamlessly adapts to System Light / Dark theme.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const scoreNum = document.getElementById("score-num");
  const scoreProgress = document.getElementById("score-progress");
  const verdictBadge = document.getElementById("verdict-badge");
  const verdictSummary = document.getElementById("verdict-summary");
  const domainValue = document.getElementById("domain-value");
  const reasonsList = document.getElementById("reasons-list");
  const btnRescan = document.getElementById("btn-rescan");
  const sslBadge = document.getElementById("ssl-badge");
  const sslText = document.getElementById("ssl-text");

  const tierBrand = document.getElementById("tier-brand-status");
  const tierForm = document.getElementById("tier-form-status");
  const tierMl = document.getElementById("tier-ml-status");
  const tierXai = document.getElementById("tier-xai-status");

  const mlMethodsList = document.getElementById("ml-methods-list");
  const mlMethodsCard = document.getElementById("ml-methods-card");

  // Query current active browser tab
  let activeTab = null;
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs[0];
  } catch (e) {
    console.debug("[Aletheor Popup] Tab query notice:", e);
  }

  if (!activeTab || !activeTab.id) {
    domainValue.textContent = "Không tìm thấy tab đang kích hoạt";
    return;
  }

  // Display initial URL hostname & SSL status
  let urlObj = null;
  try {
    urlObj = new URL(activeTab.url);
    domainValue.textContent = urlObj.hostname || activeTab.url;
    domainValue.title = activeTab.url;

    if (urlObj.protocol === "https:") {
      sslBadge.style.display = "inline-flex";
      sslText.textContent = "BẢO MẬT";
    } else {
      sslBadge.style.display = "inline-flex";
      sslBadge.style.color = "var(--danger-color)";
      sslBadge.style.background = "var(--danger-bg)";
      sslText.textContent = "KHÔNG HTTPS";
    }
  } catch (e) {
    domainValue.textContent = activeTab.url || "Nội bộ trình duyệt";
    sslBadge.style.display = "none";
  }

  /**
   * Updates HUD gauge display and color styles
   */
  function renderInspectionUI(data) {
    if (!data || !data.result) {
      scoreNum.textContent = "--";
      verdictBadge.textContent = "CHƯA QUÉT";
      verdictBadge.className = "verdict-tag";
      verdictSummary.textContent = "Trang chưa được giám định. Nhấn 'Quét Lại Trang' để kích hoạt bộ lọc bảo vệ.";
      reasonsList.innerHTML = `<div class="diagnostics-placeholder">Trang chưa được giám định. Nhấn 'Quét Lại Trang' để bắt đầu.</div>`;
      return;
    }

    const { result, url } = data;
    const score = Math.max(0, Math.min(100, Number(result.trust_score) || 0));

    // Update Domain Display
    try {
      const u = new URL(url || activeTab.url);
      domainValue.textContent = u.hostname || url;
      domainValue.title = url || activeTab.url;
    } catch (e) {
      domainValue.textContent = url || activeTab.url;
    }

    // Radial Gauge Animation (r=40, circumference ~ 251.32)
    scoreNum.textContent = score;
    const circumference = 251.32;
    const offset = circumference - (score / 100) * circumference;
    scoreProgress.style.strokeDashoffset = offset;

    // Reset verdict tag classes
    verdictBadge.className = "verdict-tag";

    // Set colors & text according to verdict
    if (result.verdict === "DANGER") {
      verdictBadge.textContent = "NGUY HIỂM";
      verdictBadge.classList.add("danger");
      verdictSummary.textContent = result.recommended_action || "Cảnh báo an ninh: Phát hiện trang web độc hại hoặc bẫy lừa đảo!";
      scoreProgress.style.stroke = "var(--danger-color)";
      scoreNum.style.color = "var(--danger-color)";
    } else if (result.verdict === "WARNING") {
      verdictBadge.textContent = "CẢNH BÁO";
      verdictBadge.classList.add("warning");
      verdictSummary.textContent = result.recommended_action || "Cảnh báo thận trọng: Trang web có dấu hiệu bất thường về cấu trúc hoặc chứng chỉ.";
      scoreProgress.style.stroke = "var(--warning-color)";
      scoreNum.style.color = "var(--warning-color)";
    } else {
      verdictBadge.textContent = "AN TOÀN";
      verdictBadge.classList.add("safe");
      verdictSummary.textContent = result.recommended_action || "Trang web được bảo vệ an toàn. Không phát hiện dấu hiệu lừa đảo hay rò rỉ dữ liệu.";
      scoreProgress.style.stroke = "var(--safe-color)";
      scoreNum.style.color = "var(--safe-color)";
    }

    // Update 4-Tier Matrix Indicators
    // Tier 1: Whitelist (Top 100M / Sovereign)
    const hasWhitelistExemption = result.reasons && result.reasons.some(r =>
      r.badge && (r.badge.includes("WHITELIST") || r.badge.includes("EXEMPTION"))
    );
    if (result.verdict === "SAFE" && hasWhitelistExemption) {
      tierBrand.textContent = "PASSED";
      tierBrand.className = "tier-badge pass";
    } else if (result.threat_type === "BRAND_IMPERSONATION" || (result.reasons && result.reasons.some(r => r.badge === "BRAND_CREDENTIAL_TRAP"))) {
      tierBrand.textContent = "FAILED";
      tierBrand.className = "tier-badge fail";
    } else {
      tierBrand.textContent = "VERIFIED";
      tierBrand.className = "tier-badge pass";
    }

    // Tier 2: Form Leak (Anti-Exfiltration)
    const hasFormLeak = result.reasons && result.reasons.some(r =>
      r.badge && (r.badge.includes("EXFILTRATION") || r.badge.includes("DATA_SINK") || r.badge.includes("FORMLESS"))
    );
    if (hasFormLeak) {
      tierForm.textContent = "CRITICAL";
      tierForm.className = "tier-badge fail";
    } else if (result.verdict === "SAFE") {
      tierForm.textContent = "SECURE";
      tierForm.className = "tier-badge pass";
    } else {
      tierForm.textContent = "CHECKED";
      tierForm.className = "tier-badge pass";
    }

    // Tier 3: AI ONNX 120D Model
    const hasOnnxThreat = result.reasons && result.reasons.some(r =>
      r.badge === "ALETHEOR_ONNX_THREAT_DETECTED" || r.badge === "KASPERSKY_ONNX_THREAT_DETECTED"
    );
    if (hasOnnxThreat) {
      tierMl.textContent = "THREAT";
      tierMl.className = "tier-badge fail";
    } else if (score >= 85) {
      tierMl.textContent = "CLEAN (<1ms)";
      tierMl.className = "tier-badge pass";
    } else if (score >= 50) {
      tierMl.textContent = "SUSPICIOUS";
      tierMl.className = "tier-badge warn";
    } else {
      tierMl.textContent = "HIGH RISK";
      tierMl.className = "tier-badge fail";
    }

    // Tier 4: XAI Reason & Gambling
    const isGambling = result.threat_type === "ILLICIT_GAMBLING_PLATFORM" || (result.reasons && result.reasons.some(r => r.badge.includes("GAMBLING")));
    if (isGambling) {
      tierXai.textContent = "VETO BLOCKED";
      tierXai.className = "tier-badge fail";
    } else if (result.reasons && result.reasons.length > 0) {
      tierXai.textContent = `${result.reasons.length} Badges`;
      tierXai.className = result.verdict === "DANGER" ? "tier-badge fail" : (result.verdict === "WARNING" ? "tier-badge warn" : "tier-badge pass");
    } else {
      tierXai.textContent = "OPTIMAL";
      tierXai.className = "tier-badge pass";
    }

    // Render ML Decision Methods & Attributions Panel
    if (mlMethodsList) {
      mlMethodsList.innerHTML = "";
      const attributions = result.ml_attributions ? [...result.ml_attributions] : [];

      // Also extract any ML_METHOD_* items from reasons if not already present
      if (attributions.length === 0 && result.reasons) {
        result.reasons.forEach(r => {
          if (r.badge && r.badge.startsWith("ML_METHOD_")) {
            const raw = r.detail || "";
            let methodName = "Phân tích Học máy";
            let desc = raw;
            if (raw.startsWith("[") && raw.includes("]")) {
              methodName = raw.substring(1, raw.indexOf("]"));
              desc = raw.substring(raw.indexOf("]") + 1).trim();
            }
            attributions.push({
              method_name: methodName,
              severity: result.verdict === "DANGER" ? "CRITICAL" : "HIGH",
              detail: desc
            });
          }
        });
      }

      if (attributions.length > 0) {
        attributions.forEach((attr) => {
          const item = document.createElement("div");
          const sevClass = (attr.severity || "MEDIUM").toLowerCase();
          item.className = `ml-method-item ${sevClass}`;
          item.innerHTML = `
            <div class="ml-method-header">
              <span class="ml-method-name">${escapeHtml(attr.method_name || "Phân tích Học máy")}</span>
              <span class="ml-method-severity ${sevClass}">${escapeHtml(attr.severity || "HIGH")}</span>
            </div>
            <div class="ml-method-detail">${escapeHtml(attr.detail || "")}</div>
          `;
          mlMethodsList.appendChild(item);
        });
      } else if (result.verdict === "SAFE") {
        mlMethodsList.innerHTML = `
          <div class="ml-method-item clean">
            <div class="ml-method-header">
              <span class="ml-method-name">Độ An Toàn Đạt Chuẩn AI</span>
              <span class="ml-method-severity clean">PASSED</span>
            </div>
            <div class="ml-method-detail">Mô hình AI xác nhận trang web không có dấu hiệu bất thường về hình thái, biểu mẫu hay thị giác (120 đặc trưng đạt chuẩn an toàn).</div>
          </div>
        `;
      } else {
        mlMethodsList.innerHTML = `
          <div class="ml-method-item high">
            <div class="ml-method-header">
              <span class="ml-method-name">Phủ Quyết Danh Mục Cứng (Category Veto)</span>
              <span class="ml-method-severity high">ALARM</span>
            </div>
            <div class="ml-method-detail">Hệ thống phát hiện dấu hiệu vi phạm pháp luật hoặc bẫy lừa đảo trực diện, kích hoạt cơ chế khóa bảo vệ tối thượng.</div>
          </div>
        `;
      }
    }

    // Render Diagnostic Reasons List (XAI)
    reasonsList.innerHTML = "";
    if (result.reasons && result.reasons.length > 0) {
      result.reasons.forEach((r) => {
        const item = document.createElement("div");
        const isThreatBadge = result.verdict === "DANGER" || (r.badge && (r.badge.includes("THREAT") || r.badge.includes("TRAP") || r.badge.includes("EXFILTRATION")));
        item.className = `diagnostic-item ${isThreatBadge ? "danger" : ""}`;

        // Clean badge label (replace any leftover prefixes)
        const displayBadge = (r.badge || "DIAGNOSTIC").replace("KASPERSKY_", "ALETHEOR_");
        item.innerHTML = `<span class="diagnostic-badge-tag">${escapeHtml(displayBadge)}</span> ${escapeHtml(r.detail || "")}`;
        reasonsList.appendChild(item);
      });
    } else {
      reasonsList.innerHTML = `<div class="diagnostics-placeholder">Trang hoàn toàn an toàn. Không phát hiện dấu hiệu bất thường.</div>`;
    }
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
  }

  // Fetch cached result from Background Service Worker
  chrome.runtime.sendMessage(
    { action: "GET_LATEST_RESULT", tabId: activeTab.id },
    (response) => {
      renderInspectionUI(response);
    }
  );

  // Re-scan button handler
  btnRescan.addEventListener("click", () => {
    btnRescan.innerHTML = `
      <svg class="button-icon" style="animation: aletheorPulse 1s infinite" viewBox="0 0 24 24">
        <path d="M12 4V1L8 5l4 4V6c3.31 0 6 2.69 6 6 0 1.01-.25 1.97-.7 2.8l1.46 1.46C19.54 15.03 20 13.57 20 12c0-4.42-3.58-8-8-8zm0 14c-3.31 0-6-2.69-6-6 0-1.01.25-1.97.7-2.8L5.24 7.74C4.46 8.97 4 10.43 4 12c0 4.42 3.58 8 8 8v3l4-4-4-4v3z"/>
      </svg>
      <span>Đang quét lại...</span>
    `;
    chrome.tabs.reload(activeTab.id, () => {
      setTimeout(() => {
        window.close();
      }, 500);
    });
  });
});
