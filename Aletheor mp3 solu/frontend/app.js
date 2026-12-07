const CATEGORY_LABELS = {
  VOICE_AUTHORITY_IMPERSONATION: "Mạo danh cơ quan chức năng / nhân viên chính thức",
  VOICE_LEGAL_THREAT: "Đe dọa pháp lý, bắt giữ",
  VOICE_CREDENTIAL_REQUEST: "Yêu cầu OTP / mật khẩu / PIN",
  VOICE_PAYMENT_REQUEST: "Yêu cầu chuyển tiền / nộp phạt",
  VOICE_QR_PAYMENT: "Lừa đảo thanh toán qua mã QR",
  VOICE_URGENCY: "Thúc ép thời gian",
  VOICE_ISOLATION: "Yêu cầu giữ bí mật / cô lập nạn nhân",
  VOICE_GAMBLING_INVESTMENT: "Mời cá cược / đầu tư sinh lời",
  VOICE_MALWARE_DOWNLOAD: "Cài ứng dụng / tải tệp",
  VOICE_BRAND_MISREPRESENTATION: "Nhắc tới thương hiệu tài chính",
  VOICE_FAKE_AUTHORITY_POLICE_COMMON: "Kịch bản giả cảnh sát kinh điển",
  VOICE_FAMILY_EMERGENCY: "Giả danh người thân / cấp cứu",
  PHISHING_BRAND_IMPERSONATION: "Mạo danh thương hiệu / ngân hàng",
  ONLINE_GAMBLING: "Cá cược / sòng bạc trực tuyến",
  INVESTMENT_PONZI_SCAM: "Lừa đảo đầu tư / đa cấp",
  PSYCHOLOGICAL_COERCION: "Thao túng tâm lý",
  CREDENTIAL_THEFT: "Đánh cắp thông tin đăng nhập",
  DELIVERY_PAYMENT_SCAM: "Lừa đảo giao hàng / thanh toán",
  MALWARE_DOWNLOAD: "Phát tánh mã độc",
  MULTIMODAL_BRAND_SPOOFING: "Giả mạo đa phương thức",
  SAFE_LOOKALIKE: "Dấu hiệu nội dung lành mạnh",
  UNSURE: "Chưa đủ cơ sở phân loại",
};

const RISK_LABELS = {
  LOW: "RỦI RO THẤP",
  MEDIUM: "RỦI RO TRUNG BÌNH",
  HIGH: "RỦI RO CAO",
  CRITICAL: "RỦI RO NGHIÊM TRỌNG",
};
const VERDICT_LABELS = { SAFE: "AN TOÀN", WARNING: "CẢNH BÁO", DANGER: "NGUY HIỂM" };

const els = {
  file: document.getElementById("file"),
  browse: document.getElementById("browse"),
  dropzone: document.getElementById("dropzone"),
  dropzoneTitle: document.getElementById("dropzone-title"),
  filePreview: document.getElementById("file-preview"),
  fileName: document.getElementById("file-name"),
  fileSize: document.getElementById("file-size"),
  player: document.getElementById("player"),
  caller: document.getElementById("caller"),
  note: document.getElementById("note"),
  consent: document.getElementById("consent"),
  submit: document.getElementById("submit"),
  reset: document.getElementById("reset"),
  tabFile: document.getElementById("tab-file"),
  tabManual: document.getElementById("tab-manual"),
  panelFile: document.getElementById("panel-file"),
  panelManual: document.getElementById("panel-manual"),
  manualTranscript: document.getElementById("manual-transcript"),
  manualCaller: document.getElementById("manual-caller"),
  manualConsent: document.getElementById("manual-consent"),
  submitManual: document.getElementById("submit-manual"),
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
  sttChip: document.getElementById("stt-chip"),
  categoryChips: document.getElementById("category-chips"),
  explanation: document.getElementById("explanation"),
  callerAnalysis: document.getElementById("caller-analysis"),
  reasonList: document.getElementById("reason-list"),
  actionList: document.getElementById("action-list"),
  voiceBlock: document.getElementById("voice-block"),
  voiceList: document.getElementById("voice-list"),
  evidenceBlock: document.getElementById("evidence-block"),
  evidenceList: document.getElementById("evidence-list"),
  uncertaintyBlock: document.getElementById("uncertainty-block"),
  uncertaintyList: document.getElementById("uncertainty-list"),
  linkBlock: document.getElementById("link-block"),
  linkList: document.getElementById("link-list"),
  phoneBlock: document.getElementById("phone-block"),
  phoneChips: document.getElementById("phone-chips"),
  accountBlock: document.getElementById("account-block"),
  accountChips: document.getElementById("account-chips"),
  audioBlock: document.getElementById("audio-block"),
  audioMeta: document.getElementById("audio-meta"),
  recordingProfile: document.getElementById("recording-profile"),
  transcriptBlock: document.getElementById("transcript-block"),
  transcriptText: document.getElementById("transcript-text"),
  disclaimer: document.getElementById("disclaimer"),
  pillAi: document.getElementById("pill-ai"),
  pillStt: document.getElementById("pill-stt"),
  pillCore: document.getElementById("pill-core"),
  footerCore: document.getElementById("footer-core"),
  modelSelect: document.getElementById("model-select"),
  modelHint: document.getElementById("model-hint"),
};

let selectedFile = null;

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
    const sttReady = data.transcription_enabled;
    const backends = (data.transcription_backends || []).join(", ") || "chưa có";
    setPill(els.pillStt, sttReady, sttReady ? `Chuyển giọng nói: ${backends}` : "Chuyển giọng nói: chưa có khóa");
    setPill(els.pillCore, data.core_reachable, data.core_reachable ? "Core: đã kết nối" : "Core: không phản hồi");
    els.footerCore.textContent = `Aletheor Core: ${data.core_url} (${data.core_reachable ? "sẵn sàng" : "ngoại tuyến"})`;
    loadModels(data);
  } catch (error) {
    setPill(els.pillAi, false, "AI: không kiểm tra được");
    setPill(els.pillStt, false, "Chuyển giọng nói: không kiểm tra được");
    setPill(els.pillCore, false, "Core: không kiểm tra được");
  }
}

function loadModels(health) {
  const models = health.available_models || [];
  els.modelSelect.innerHTML = "";
  if (!models.length) {
    els.modelHint.textContent = "Không lấy được danh sách model.";
    return;
  }
  models.forEach((item) => {
    const option = document.createElement("option");
    option.value = item.id;
    option.textContent = item.label;
    els.modelSelect.appendChild(option);
  });
  els.modelSelect.value = health.default_model || models[0].id;
  const selected = models.find((item) => item.id === els.modelSelect.value);
  els.modelHint.textContent = `Mặc định: ${(models.find((m) => m.id === health.default_model) || models[0]).label}` +
    (selected ? ` · đang chọn: ${selected.label}` : "");
}

function selectedModel() {
  return els.modelSelect.value || "";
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
      chip.title = (item.transcript || "").slice(0, 140);
      chip.addEventListener("click", () => {
        els.manualTranscript.value = item.transcript || "";
        els.manualCaller.value = item.caller_id || "";
        switchTab("manual");
        els.manualTranscript.focus();
      });
      els.sampleList.appendChild(chip);
    });
  } catch (error) {
    els.sampleList.textContent = "Không tải được danh sách mẫu.";
  }
}

function switchTab(name) {
  const isFile = name === "file";
  els.tabFile.classList.toggle("active", isFile);
  els.tabManual.classList.toggle("active", !isFile);
  els.panelFile.hidden = !isFile;
  els.panelManual.hidden = isFile;
}

function showError(message) {
  els.placeholder.hidden = false;
  els.result.hidden = true;
  els.placeholder.querySelector("h3").textContent = "Không thể phân tích";
  els.placeholder.querySelector("p").textContent = message;
}

function renderCategories(categories) {
  els.categoryChips.innerHTML = "";
  (categories || []).forEach((category) => {
    const chip = document.createElement("span");
    const isSafe = category === "SAFE_LOOKALIKE";
    chip.className = "chip" + (isSafe || category === "UNSURE" ? "" : " risk");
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

function renderVoiceSignals(signals) {
  els.voiceBlock.hidden = !(signals && signals.length);
  els.voiceList.innerHTML = "";
  (signals || []).forEach((signal) => {
    const item = document.createElement("li");
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = `[${signal.badge}]`;
    const detail = document.createElement("div");
    detail.className = "detail";
    detail.textContent = signal.detail;
    item.appendChild(badge);
    item.appendChild(detail);
    els.voiceList.appendChild(item);
  });
}

function renderEvidence(items) {
  els.evidenceBlock.hidden = !(items && items.length);
  els.evidenceList.innerHTML = "";
  (items || []).forEach((item) => {
    const card = document.createElement("div");
    card.className = "evidence-card";
    const label = document.createElement("span");
    label.className = "evidence-label";
    label.textContent = CATEGORY_LABELS[item.label] || item.label;
    const quote = document.createElement("blockquote");
    quote.className = "evidence-quote";
    quote.textContent = item.quote;
    card.appendChild(label);
    card.appendChild(quote);
    if (item.comment) {
      const comment = document.createElement("p");
      comment.className = "evidence-comment";
      comment.textContent = item.comment;
      card.appendChild(comment);
    }
    els.evidenceList.appendChild(card);
  });
}

function renderUncertainties(items) {
  els.uncertaintyBlock.hidden = !(items && items.length);
  els.uncertaintyList.innerHTML = "";
  (items || []).forEach((item) => {
    const entry = document.createElement("li");
    entry.textContent = item;
    els.uncertaintyList.appendChild(entry);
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

function renderChips(container, block, values) {
  block.hidden = !(values && values.length);
  container.innerHTML = "";
  (values || []).forEach((value) => {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.textContent = value;
    container.appendChild(chip);
  });
}

function renderAudioMeta(meta) {
  const hasMeta = meta && meta.filename;
  els.audioBlock.hidden = !hasMeta;
  els.audioMeta.innerHTML = "";
  if (!hasMeta) {
    els.recordingProfile.hidden = true;
    return;
  }
  const rows = [
    ["Tệp", meta.filename],
    ["Định dạng", meta.format],
    ["Thời lượng", meta.duration_seconds ? `${meta.duration_seconds}s` : "—"],
    ["Bitrate", meta.bitrate_kbps ? `${meta.bitrate_kbps} kbps` : "—"],
    ["Tần số lấy mẫu", meta.sample_rate_hz ? `${meta.sample_rate_hz} Hz` : "—"],
    ["Kênh", meta.channels || "—"],
    ["Dung lượng", `${Math.round((meta.size_bytes || 0) / 1024)} KB`],
  ];
  rows.forEach(([label, value]) => {
    const cell = document.createElement("div");
    cell.className = "meta-cell";
    const key = document.createElement("span");
    key.className = "meta-key";
    key.textContent = label;
    const val = document.createElement("strong");
    val.className = "meta-val";
    val.textContent = value;
    cell.appendChild(key);
    cell.appendChild(val);
    els.audioMeta.appendChild(cell);
  });
  if (meta.recording_profile) {
    els.recordingProfile.hidden = false;
    els.recordingProfile.textContent = `Hồ sơ bản ghi: ${meta.recording_profile}`;
  } else {
    els.recordingProfile.hidden = true;
  }
  if (meta.probe_note) {
    const note = document.createElement("p");
    note.className = "meta-val";
    note.textContent = `Ghi chú kỹ thuật: ${meta.probe_note}`;
    els.audioMeta.appendChild(note);
  }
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
  const meta = data.ai_meta || {};
  const decisionSource = meta.decision_source || "";
  els.modeChip.textContent =
    decisionSource === "ai-labels"
      ? "Chế độ: AI quyết định theo nhãn AI gắn"
      : "Chế độ: chỉ ghi nhận gợi ý (chưa có AI)";
  els.latencyChip.textContent = `Độ trễ: ${meta.total_latency_ms ?? "-"} ms`;
  els.confidenceChip.textContent = `Độ tin cậy: ${meta.confidence || "-"}`;
  els.sttChip.textContent = data.transcript_source ? `STT: ${data.transcript_source}` : "STT: thủ công";
  const usedModel = meta.model || meta.requested_model;
  if (usedModel) {
    els.sttChip.textContent += ` · ${usedModel.replace("gemini-", "")}`;
  }

  renderCategories(data.categories);
  els.explanation.textContent = data.explanation || "";
  if (meta.caller_analysis) {
    els.callerAnalysis.hidden = false;
    els.callerAnalysis.textContent = `Phân tích người gọi: ${meta.caller_analysis}`;
  } else {
    els.callerAnalysis.hidden = true;
  }

  renderAudioMeta(data.audio_meta);
  const hasTranscript = !!(data.transcript && data.transcript.trim());
  els.transcriptBlock.hidden = !hasTranscript;
  els.transcriptText.textContent = hasTranscript ? data.transcript : "";

  renderVoiceSignals(data.voice_signals);
  renderEvidence(data.evidence);
  renderUncertainties(data.uncertainties);
  renderReasons(data.reasons);
  renderActions(data.recommended_actions);
  renderLinks(data.links);
  renderChips(els.phoneChips, els.phoneBlock, data.detected_phone_numbers);
  renderChips(els.accountChips, els.accountBlock, data.detected_account_numbers);
  els.disclaimer.textContent = data.disclaimer || "";
}

function handleFile(file) {
  if (!file) return;
  selectedFile = file;
  els.fileName.textContent = file.name;
  els.fileSize.textContent = `${(file.size / 1024 / 1024).toFixed(2)} MB`;
  els.player.src = URL.createObjectURL(file);
  els.filePreview.hidden = false;
  els.dropzoneTitle.textContent = file.name;
}

async function submitFile() {
  if (!selectedFile) {
    showError("Hãy chọn hoặc kéo thả một tệp âm thanh vào khung bên trái trước khi phân tích.");
    return;
  }
  els.submit.disabled = true;
  els.submit.textContent = "Đang chuyển giọng nói và phân tích...";
  try {
    const form = new FormData();
    form.append("file", selectedFile);
    form.append("caller_id", els.caller.value || "");
    form.append("note", els.note.value || "");
    form.append("consent_ai", els.consent.checked ? "true" : "false");
    form.append("model", selectedModel());
    const response = await fetch("/api/v1/check-audio", { method: "POST", body: form });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Lỗi máy chủ");
    }
    renderResult(data);
  } catch (error) {
    showError(`Lỗi: ${error.message}`);
  } finally {
    els.submit.disabled = false;
    els.submit.textContent = "Phân tích tệp âm thanh";
  }
}

async function submitManual() {
  const transcript = els.manualTranscript.value.trim();
  if (!transcript) {
    showError("Hãy dán nội dung lời nói vào ô chép lời trước khi phân tích.");
    return;
  }
  els.submitManual.disabled = true;
  els.submitManual.textContent = "Đang phân tích...";
  try {
    const response = await fetch("/api/v1/check-transcript", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        transcript,
        caller_id: els.manualCaller.value || "",
        note: "",
        consent_ai: els.manualConsent.checked,
        model: selectedModel(),
      }),
    });
    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Lỗi máy chủ");
    }
    renderResult(data);
  } catch (error) {
    showError(`Lỗi: ${error.message}`);
  } finally {
    els.submitManual.disabled = false;
    els.submitManual.textContent = "Phân tích văn bản lời nói";
  }
}

els.browse.addEventListener("click", () => els.file.click());
els.file.addEventListener("change", (event) => handleFile(event.target.files[0]));
els.dropzone.addEventListener("click", (event) => {
  if (event.target !== els.browse) els.file.click();
});
els.dropzone.addEventListener("dragover", (event) => {
  event.preventDefault();
  els.dropzone.classList.add("dragging");
});
els.dropzone.addEventListener("dragleave", () => els.dropzone.classList.remove("dragging"));
els.dropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  els.dropzone.classList.remove("dragging");
  if (event.dataTransfer.files && event.dataTransfer.files.length) {
    handleFile(event.dataTransfer.files[0]);
  }
});

els.tabFile.addEventListener("click", () => switchTab("file"));
els.tabManual.addEventListener("click", () => switchTab("manual"));
els.submit.addEventListener("click", submitFile);
els.submitManual.addEventListener("click", submitManual);
els.reset.addEventListener("click", () => {
  selectedFile = null;
  els.file.value = "";
  els.player.removeAttribute("src");
  els.filePreview.hidden = true;
  els.dropzoneTitle.textContent = "Kéo thả tệp âm thanh vào đây";
  els.caller.value = "";
  els.note.value = "";
  els.result.hidden = true;
  els.placeholder.hidden = false;
  els.placeholder.querySelector("h3").textContent = "Chưa có kết quả";
  els.placeholder.querySelector("p").textContent =
    "Tải tệp mp3 lên để hệ thống chuyển giọng nói thành văn bản, đưa cho AI đánh giá mức độ lừa đảo và đưa ra hướng xử lý cụ thể.";
});

loadHealth();
loadSamples();
