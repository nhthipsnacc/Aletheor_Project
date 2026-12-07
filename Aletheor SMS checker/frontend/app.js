const CATEGORY_LABELS = {
  PHISHING_BRAND_IMPERSONATION: "Giả mạo thương hiệu / ngân hàng",
  ONLINE_GAMBLING: "Cá cược / sòng bạc trực tuyến",
  INVESTMENT_PONZI_SCAM: "Lừa đảo đầu tư / đa cấp",
  PSYCHOLOGICAL_COERCION: "Thao túng tâm lý / đe dọa",
  CREDENTIAL_THEFT: "Đánh cắp thông tin đăng nhập",
  DELIVERY_PAYMENT_SCAM: "Lừa đảo giao hàng / thanh toán",
  MALWARE_DOWNLOAD: "Phát tánh mã độc",
  MULTIMODAL_BRAND_SPOOFING: "Giả mạo đa phương thức",
  UNSURE: "Chưa đủ cơ sở phân loại",
};

const RISK_LABELS = { LOW: "RỦI RO THẤP", MEDIUM: "RỦI RO TRUNG BÌNH", HIGH: "RỦI RO CAO", CRITICAL: "RỦI RO NGHIÊM TRỌNG" };
const VERDICT_LABELS = { SAFE: "AN TOÀN", WARNING: "CẢNH BÁO", DANGER: "NGUY HIỂM" };

const els = {
  sender: document.getElementById("sender"),
  phone: document.getElementById("phone"),
  message: document.getElementById("message"),
  consent: document.getElementById("consent"),
  submit: document.getElementById("submit"),
  reset: document.getElementById("reset"),
  sampleList: document.getElementById("sample-list"),
  placeholder: document.getElementById("placeholder"),
  result: document.getElementById("result"),
  verdictCard: document.getElementById("verdict-card"),
  ringFg: document.getElementById("ring-fg"),
  score: document.getElementById("score"),
  verdictLabel: document.getElementById("verdict-label"),
  riskBadge: document.getElementById("risk-badge"),
  summary: document.getElementById("summary"),
  modeChip: document.getElementById("mode-chip"),
  latencyChip: document.getElementById("latency-chip"),
  confidenceChip: document.getElementById("confidence-chip"),
  categoryChips: document.getElementById("category-chips"),
  explanation: document.getElementById("explanation"),
  senderAnalysis: document.getElementById("sender-analysis"),
  reasonList: document.getElementById("reason-list"),
  actionList: document.getElementById("action-list"),
  linkBlock: document.getElementById("link-block"),
  linkList: document.getElementById("link-list"),
  phoneBlock: document.getElementById("phone-block"),
  phoneChips: document.getElementById("phone-chips"),
  disclaimer: document.getElementById("disclaimer"),
  pillAi: document.getElementById("pill-ai"),
  pillCore: document.getElementById("pill-core"),
  footerCore: document.getElementById("footer-core"),
};

function setPill(element, online, text) {
  element.classList.remove("online", "offline");
  element.classList.add(online ? "online" : "offline");
  element.querySelector("span").textContent = text;
}

async function loadHealth() {
  try {
    const response = await fetch("/api/v1/health");
    const data = await response.json();
    setPill(els.pillAi, data.ai_enabled, data.ai_enabled ? `AI: ${data.ai_model}` : "AI: chưa có khóa API");
    setPill(els.pillCore, data.core_reachable, data.core_reachable ? "Core: đã kết nối" : "Core: không phản hồi");
    els.footerCore.textContent = `Aletheor Core: ${data.core_url} (${data.core_reachable ? "sẵn sàng" : "ngoại tuyến"})`;
  } catch (error) {
    setPill(els.pillAi, false, "AI: không kiểm tra được");
    setPill(els.pillCore, false, "Core: không kiểm tra được");
  }
}

async function loadSamples() {
  try {
    const response = await fetch("/api/v1/samples");
    const data = await response.json();
    const items = data.samples || [];
    els.sampleList.innerHTML = "";
    items.forEach((item) => {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = "sample-chip";
      chip.textContent = item.label;
      chip.title = item.message.slice(0, 120);
      chip.addEventListener("click", () => {
        els.sender.value = item.sender_name || "";
        els.phone.value = item.phone_number || "";
        els.message.value = item.message;
        els.message.focus();
      });
      els.sampleList.appendChild(chip);
    });
  } catch (error) {
    els.sampleList.textContent = "Không tải được danh sách mẫu.";
  }
}

function renderCategories(categories) {
  els.categoryChips.innerHTML = "";
  (categories || []).forEach((category) => {
    const chip = document.createElement("span");
    chip.className = "chip" + (category === "UNSURE" ? "" : " risk");
    chip.textContent = CATEGORY_LABELS[category] || category;
    els.categoryChips.appendChild(chip);
  });
}

function renderReasons(reasons) {
  els.reasonList.innerHTML = "";
  (reasons || []).forEach((reason) => {
    const item = document.createElement("li");
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = `[${reason.badge}]`;
    const detail = document.createElement("div");
    detail.className = "detail";
    detail.textContent = reason.detail;
    item.appendChild(badge);
    item.appendChild(detail);
    els.reasonList.appendChild(item);
  });
}

function renderActions(actions) {
  els.actionList.innerHTML = "";
  (actions || []).forEach((action) => {
    const item = document.createElement("li");
    item.textContent = action;
    els.actionList.appendChild(item);
  });
}

function renderLinks(links) {
  els.linkBlock.hidden = !(links && links.length);
  els.linkList.innerHTML = "";
  (links || []).forEach((link) => {
    const card = document.createElement("div");
    const verdict = (link.verdict || "WARNING").toLowerCase();
    card.className = `link-card ${verdict}`;

    const head = document.createElement("div");
    head.className = "link-head";
    const url = document.createElement("span");
    url.className = "link-url";
    url.textContent = link.url;
    const badge = document.createElement("span");
    badge.className = "link-verdict";
    badge.textContent = `${VERDICT_LABELS[link.verdict] || link.verdict || "?"} · ${link.trust_score ?? "?"}/100`;
    head.appendChild(url);
    head.appendChild(badge);

    const meta = document.createElement("div");
    meta.className = "link-meta";
    const parts = [`Nguồn: ${link.source}`, `Trạng thái: ${link.status}`];
    if (link.threat_type) parts.push(`Loại: ${link.threat_type}`);
    if (link.page_title) parts.push(`Tiêu đề: ${link.page_title}`);
    meta.textContent = parts.join(" | ");

    card.appendChild(head);
    card.appendChild(meta);

    if (link.reasons && link.reasons.length) {
      const list = document.createElement("ul");
      list.className = "link-reasons";
      link.reasons.forEach((reason) => {
        const li = document.createElement("li");
        li.textContent = `[${reason.badge}] ${reason.detail}`;
        list.appendChild(li);
      });
      card.appendChild(list);
    }
    if (link.recommended_action) {
      const action = document.createElement("p");
      action.className = "link-meta";
      action.textContent = `Khuyến nghị: ${link.recommended_action}`;
      card.appendChild(action);
    }
    els.linkList.appendChild(card);
  });
}

function renderPhones(phones) {
  els.phoneBlock.hidden = !(phones && phones.length);
  els.phoneChips.innerHTML = "";
  (phones || []).forEach((phone) => {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = phone;
    els.phoneChips.appendChild(chip);
  });
}

function renderResult(data) {
  els.placeholder.hidden = true;
  els.result.hidden = false;

  const verdict = (data.verdict || "WARNING").toLowerCase();
  els.verdictCard.classList.remove("safe", "warning", "danger");
  els.verdictCard.classList.add(verdict);
  els.verdictLabel.textContent = VERDICT_LABELS[data.verdict] || data.verdict;
  els.riskBadge.textContent = RISK_LABELS[data.risk_level] || data.risk_level || "";
  els.score.textContent = data.safety_score ?? 0;

  const circumference = 2 * Math.PI * 52;
  const offset = circumference * (1 - Math.min(100, Math.max(0, data.safety_score ?? 0)) / 100);
  els.ringFg.style.strokeDasharray = circumference;
  els.ringFg.style.strokeDashoffset = offset;

  els.summary.textContent = data.summary || "";
  els.modeChip.textContent = data.analysis_mode === "ai+core" ? "Chế độ: AI + Aletheor Core" : "Chế độ: quy tắc cục bộ";
  const meta = data.ai_meta || {};
  els.latencyChip.textContent = `Độ trễ: ${meta.total_latency_ms ?? "-"} ms`;
  els.confidenceChip.textContent = `Độ tin cậy: ${meta.confidence || "-"}`;

  renderCategories(data.categories);
  els.explanation.textContent = data.explanation || "";
  if (meta.sender_analysis) {
    els.senderAnalysis.hidden = false;
    els.senderAnalysis.textContent = `Phân tích người gửi: ${meta.sender_analysis}`;
  } else {
    els.senderAnalysis.hidden = true;
  }
  renderReasons(data.reasons);
  renderActions(data.recommended_actions);
  renderLinks(data.links);
  renderPhones(data.detected_phone_numbers);
  els.disclaimer.textContent = data.disclaimer || "";
}

async function submit(event) {
  event.preventDefault();
  const message = els.message.value.trim();
  if (!message) {
    els.message.focus();
    return;
  }
  els.submit.disabled = true;
  els.submit.textContent = "Đang phân tích...";
  try {
    const response = await fetch("/api/v1/check-sms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sender_name: els.sender.value,
        phone_number: els.phone.value,
        message,
        consent_ai: els.consent.checked,
      }),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Lỗi máy chủ");
    }
    renderResult(data);
  } catch (error) {
    els.placeholder.hidden = false;
    els.result.hidden = true;
    els.placeholder.querySelector("p").textContent = `Lỗi: ${error.message}`;
  } finally {
    els.submit.disabled = false;
    els.submit.textContent = "Phân tích tin nhắn";
  }
}

els.submit.addEventListener("click", submit);
els.reset.addEventListener("click", () => {
  els.sender.value = "";
  els.phone.value = "";
  els.message.value = "";
  els.result.hidden = true;
  els.placeholder.hidden = false;
  els.placeholder.querySelector("p").textContent = "Nhập nội dung tin nhắn bên trái để hệ thống phân tích ý đồ, mức độ an toàn và hành động khuyến nghị.";
});

loadHealth();
loadSamples();
