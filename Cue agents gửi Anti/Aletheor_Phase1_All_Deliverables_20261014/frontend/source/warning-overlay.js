/*
 * Aletheor warning overlay — reference implementation for an extension content script.
 * Run from the extension's isolated content-script world; do not inject into page MAIN world.
 * Dynamic values are rendered with textContent (never interpolate untrusted data into HTML/CSS).
 */
(() => {
  'use strict';

  const HOST_ID = 'aletheor-warning-overlay-host';
  const MAX_REASONS = 8;
  const MAX_TEXT = 240;
  let active = null;
  const REASON_COPY = Object.freeze({
    DOMAIN_IDENTITY_MISMATCH: Object.freeze({ title: 'Tên miền chưa khớp định danh dự kiến', detail: 'Origin hiện tại không khớp quy tắc định danh đã được cấu hình.' }),
    FORM_DESTINATION_MISMATCH: Object.freeze({ title: 'Đích gửi của biểu mẫu không khớp', detail: 'Origin đích không khớp chính sách đã cấu hình; không nhập mật khẩu hoặc mã OTP.' }),
    SUSPICIOUS_FORM_STRUCTURE: Object.freeze({ title: 'Cấu trúc biểu mẫu có tín hiệu cần xem xét', detail: 'Tín hiệu chỉ dựa trên metadata cấu trúc được allowlist; không đọc nội dung bạn đã nhập.' }),
    KNOWN_BAD_ORIGIN_MATCH: Object.freeze({ title: 'Origin khớp quy tắc cảnh báo đã biết', detail: 'Đây là kết quả đối chiếu quy tắc, không phải bằng chứng về nội dung field hoặc hành vi chạy thực tế.' }),
    INSUFFICIENT_EVIDENCE: Object.freeze({ title: 'Không đủ bằng chứng để xác nhận an toàn', detail: 'Không tiếp tục khi trạng thái phân tích là UNKNOWN hoặc chưa đủ coverage.' })
  });

  const STYLE = `
    :host {
      all: initial !important;
      position: fixed !important;
      inset: 0 !important;
      z-index: 2147483647 !important;
      display: block !important;
      width: 100vw !important;
      height: 100vh !important;
      height: 100dvh !important;
      color-scheme: dark;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif !important;
      line-height: 1.5 !important;
      direction: ltr !important;
      contain: layout style paint;
    }
    *, *::before, *::after { box-sizing: border-box; }
    .dialog {
      position: fixed; inset: 0; width: 100%; height: 100%; max-width: none; max-height: none;
      display: flex; align-items: center; justify-content: center;
      margin: 0; padding: clamp(12px, 3vw, 28px); border: 0; outline: none; overflow: auto;
      background: radial-gradient(ellipse at 50% 0%, rgba(255, 65, 78, .24), transparent 55%), #120a12;
      color: #fff; overscroll-behavior: contain;
    }
    .dialog::backdrop { background: transparent; }
    .panel {
      flex: 0 1 760px; width: min(100%, 760px); max-height: 100%; margin: auto; outline: none;
      border: 1px solid rgba(255,255,255,.17); border-radius: 24px;
      background: linear-gradient(155deg, #27101b 0%, #17121c 58%, #101b28 100%);
      box-shadow: 0 24px 90px rgba(0,0,0,.58), 0 0 0 1px rgba(255,92,102,.14);
      overflow: auto;
    }
    .topline { height: 7px; background: linear-gradient(90deg,#ff374d,#ff775e 60%,#f7b64b); }
    .content { padding: clamp(20px, 5vw, 40px); }
    .eyebrow { margin: 0 0 14px; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; color: #e5dce2; font-size: 13px; font-weight: 750; letter-spacing: .08em; text-transform: uppercase; }
    .mark { display: inline-grid; place-items: center; width: 30px; height: 30px; border-radius: 9px; background: #ff3e52; color: #190b10; font-size: 19px; font-weight: 950; letter-spacing: 0; }
    .badge { display: inline-flex; align-items: center; gap: 8px; padding: 7px 11px; border: 1px solid rgba(255,118,94,.55); border-radius: 999px; background: rgba(255,69,82,.15); color: #ffe2d8; font-size: 12px; font-weight: 850; letter-spacing: .07em; }
    .badge::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: #ff6758; box-shadow: 0 0 0 4px rgba(255,103,88,.16); }
    h1 { margin: 0; max-width: 18ch; color: #fff; font-size: clamp(28px, 5vw, 44px); line-height: 1.08; letter-spacing: -.035em; }
    .lead { margin: 16px 0 0; max-width: 62ch; color: #f3e8ed; font-size: clamp(15px, 2.2vw, 18px); }
    .site { display: flex; align-items: flex-start; gap: 10px; margin-top: 21px; padding: 13px 15px; border: 1px solid rgba(255,255,255,.13); border-radius: 13px; background: rgba(5,8,15,.3); color: #e1dbe1; font-size: 14px; overflow-wrap: anywhere; }
    .site-label { flex: 0 0 auto; color: #bcb3be; font-weight: 750; }
    .site-value { color: #fff; font-weight: 700; }
    h2 { margin: 25px 0 11px; color: #fff; font-size: 17px; line-height: 1.3; }
    .reasons { display: grid; gap: 9px; margin: 0; padding: 0; list-style: none; }
    .reason { padding: 12px 14px; border-left: 3px solid #ff6659; border-radius: 0 11px 11px 0; background: rgba(255,255,255,.055); }
    .reason-title { display: block; color: #fff; font-size: 14px; font-weight: 800; }
    .reason-detail { display: block; margin-top: 3px; color: #e0d6df; font-size: 13px; overflow-wrap: anywhere; }
    .privacy { margin: 18px 0 0; padding: 12px 14px; border-radius: 12px; background: rgba(215,243,106,.09); color: #eff4d0; font-size: 13px; }
    .privacy strong { color: #f2ffc0; }
    .actions { display: flex; flex-wrap: wrap; gap: 11px; margin-top: 22px; }
    button { min-height: 48px; padding: 12px 18px; border: 1px solid transparent; border-radius: 12px; font: inherit; font-size: 15px; font-weight: 800; cursor: pointer; }
    button:focus-visible { outline: 3px solid #d7f36a; outline-offset: 3px; }
    .exit { flex: 1 1 240px; background: #ff6659; color: #210a10; }
    .exit:hover { background: #ff806b; }
    .copy { flex: 0 1 auto; border-color: rgba(255,255,255,.26); background: rgba(255,255,255,.07); color: #fff; }
    .copy:hover { background: rgba(255,255,255,.13); }
    .status { min-height: 22px; margin: 9px 0 0; color: #d8f28f; font-size: 13px; }
    .foot { margin: 14px 0 0; color: #c5bbc5; font-size: 12px; }
    @media (max-width: 520px) {
      .dialog { padding: 8px; }
      .panel { border-radius: 18px; }
      .content { padding: 17px 15px; }
      .lead { margin-top: 11px; }
      .site { display: block; }
      .site { margin-top: 14px; padding: 10px 12px; }
      .site-value { display: block; margin-top: 3px; }
      h2 { margin: 18px 0 9px; }
      .reason { padding: 9px 11px; }
      .privacy { margin-top: 14px; padding: 10px 12px; }
      .actions { margin-top: 16px; }
      .actions { display: grid; }
      .actions button { width: 100%; }
    }
    @media (prefers-reduced-motion: no-preference) {
      .dialog { animation: appear .16s ease-out both; }
      @keyframes appear { from { opacity: .75; transform: translateY(7px) scale(.99); } to { opacity: 1; transform: none; } }
    }
  `;

  function safeOrigin(value) {
    if (typeof value !== 'string') return 'Origin chưa xác định';
    try {
      const parsed = new URL(value);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return 'Origin chưa xác định';
      return parsed.origin.slice(0, MAX_TEXT);
    } catch (error) {
      return 'Origin chưa xác định';
    }
  }

  function safeIncidentId(value) {
    if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(value.trim())) return 'ALETHEOR-UNKNOWN';
    return value.trim();
  }

  function setHostImportantStyles(host) {
    const styles = {
      all: 'initial', position: 'fixed', inset: '0', 'z-index': '2147483647',
      display: 'block', width: '100vw', height: '100vh', 'pointer-events': 'auto'
    };
    for (const [name, value] of Object.entries(styles)) host.style.setProperty(name, value, 'important');
  }

  function mount(options = {}) {
    if (!document.documentElement) throw new Error('Aletheor overlay requires a documentElement.');
    if (active) active.destroy();

    const severity = String(options.severity || 'HIGH').toUpperCase() === 'CRITICAL' ? 'CRITICAL' : 'HIGH';
    const pageOrigin = safeOrigin(options.pageOrigin || location.origin);
    const incidentId = safeIncidentId(options.incidentId);
    const reasonCodes = Array.isArray(options.reasonCodes)
      ? options.reasonCodes.filter(code => typeof code === 'string' && Object.hasOwn(REASON_COPY, code)).slice(0, MAX_REASONS)
      : [];
    const safeExit = typeof options.onSafeExit === 'function' ? options.onSafeExit : null;
    const host = document.createElement('div');
    host.id = HOST_ID;
    host.setAttribute('data-aletheor-overlay', 'true');
    setHostImportantStyles(host);
    const shadow = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = STYLE;
    shadow.appendChild(style);

    const dialog = document.createElement('dialog');
    dialog.className = 'dialog';
    dialog.setAttribute('role', 'alertdialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-labelledby', 'aletheor-title');
    dialog.setAttribute('aria-describedby', 'aletheor-description');
    dialog.tabIndex = -1;

    const top = document.createElement('div'); top.className = 'topline'; top.setAttribute('aria-hidden', 'true');
    const panel = document.createElement('div'); panel.className = 'panel';
    const content = document.createElement('div'); content.className = 'content';
    const eyebrow = document.createElement('p'); eyebrow.className = 'eyebrow';
    const mark = document.createElement('span'); mark.className = 'mark'; mark.setAttribute('aria-hidden', 'true'); mark.textContent = '!';
    const brand = document.createElement('span'); brand.textContent = 'ALETHEOR · BẢO VỆ TRỰC TUYẾN';
    const badge = document.createElement('span'); badge.className = 'badge'; badge.textContent = `MỨC ĐỘ ${severity}`;
    eyebrow.append(mark, brand, badge);

    const title = document.createElement('h1'); title.id = 'aletheor-title'; title.textContent = 'Trang này có dấu hiệu nguy hiểm';
    const description = document.createElement('p'); description.className = 'lead'; description.id = 'aletheor-description';
    description.textContent = 'Aletheor đã chặn trang này để bảo vệ bạn. Đừng nhập mật khẩu, mã OTP hoặc thông tin thanh toán.';

    const site = document.createElement('div'); site.className = 'site';
    const siteLabel = document.createElement('span'); siteLabel.className = 'site-label'; siteLabel.textContent = 'Trang được kiểm tra';
    const siteValue = document.createElement('span'); siteValue.className = 'site-value'; siteValue.textContent = pageOrigin;
    site.append(siteLabel, siteValue);

    const reasonsHeading = document.createElement('h2'); reasonsHeading.id = 'aletheor-reasons-title'; reasonsHeading.textContent = 'Vì sao trang bị chặn';
    const list = document.createElement('ul'); list.className = 'reasons'; list.setAttribute('aria-labelledby', 'aletheor-reasons-title');
    const normalizedReasons = reasonCodes.length
      ? reasonCodes.map(code => REASON_COPY[code])
      : [{ title: 'Không đủ bằng chứng để xác nhận an toàn', detail: 'Trạng thái chi tiết không được cung cấp bằng reason code đã duyệt; giữ fail-closed và không tự suy diễn.' }];
    for (const item of normalizedReasons) {
      const li = document.createElement('li'); li.className = 'reason';
      const reasonTitle = document.createElement('span'); reasonTitle.className = 'reason-title';
      const reasonDetail = document.createElement('span'); reasonDetail.className = 'reason-detail';
      reasonTitle.textContent = item.title;
      reasonDetail.textContent = item.detail;
      li.append(reasonTitle);
      if (reasonDetail.textContent) li.append(reasonDetail);
      list.appendChild(li);
    }

    const privacy = document.createElement('p'); privacy.className = 'privacy';
    const privacyStrong = document.createElement('strong'); privacyStrong.textContent = 'Quyền riêng tư: ';
    privacy.append(privacyStrong, document.createTextNode('Không nhập hoặc gửi dữ liệu cá nhân qua trang này. Overlay không cần đọc giá trị bạn đã gõ trong ô nhập.'));

    const actions = document.createElement('div'); actions.className = 'actions';
    const exitButton = document.createElement('button'); exitButton.type = 'button'; exitButton.className = 'exit'; exitButton.textContent = 'Rời trang an toàn';
    const copyButton = document.createElement('button'); copyButton.type = 'button'; copyButton.className = 'copy'; copyButton.textContent = 'Sao chép mã sự cố';
    actions.append(exitButton, copyButton);
    const live = document.createElement('p'); live.className = 'status'; live.setAttribute('aria-live', 'polite'); live.setAttribute('aria-atomic', 'true');
    const foot = document.createElement('p'); foot.className = 'foot'; foot.textContent = `Mã tham chiếu: ${incidentId} · Nếu bạn tin đây là nhầm lẫn, hãy báo cáo qua kênh hỗ trợ chính thức.`;
    content.append(eyebrow, title, description, site, reasonsHeading, list, privacy, actions, live, foot);
    panel.append(top, content); dialog.appendChild(panel); shadow.appendChild(dialog);
    document.documentElement.appendChild(host);
    dialog.showModal();

    const focusables = () => [...shadow.querySelectorAll('button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])')];
    const onKeydown = event => {
      if (event.key === 'Escape') { event.preventDefault(); event.stopImmediatePropagation(); return; }
      if (event.key !== 'Tab') return;
      const controls = focusables();
      if (!controls.length) { event.preventDefault(); dialog.focus(); return; }
      const first = controls[0], last = controls[controls.length - 1];
      if (event.shiftKey && (shadow.activeElement === first || shadow.activeElement === dialog)) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && shadow.activeElement === last) { event.preventDefault(); first.focus(); }
    };
    document.addEventListener('keydown', onKeydown, true);
    dialog.addEventListener('cancel', event => { event.preventDefault(); });

    exitButton.addEventListener('click', () => {
      if (safeExit) {
        try { safeExit({ incidentId, pageOrigin }); } catch (error) { live.textContent = 'Không thể rời trang tự động. Hãy đóng tab bằng điều khiển của trình duyệt.'; }
      } else {
        try { window.location.replace('about:blank'); }
        catch (error) { live.textContent = 'Không thể chuyển trang tự động. Hãy đóng tab bằng điều khiển của trình duyệt.'; }
      }
    });

    copyButton.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(incidentId);
        live.textContent = 'Đã sao chép mã sự cố.';
      } catch (error) {
        live.textContent = `Không sao chép được. Mã sự cố: ${incidentId}`;
      }
    });

    // Reattach a removed host (bounded) while the document remains active.
    let restoreCount = 0;
    let restoreWindow = Date.now();
    const observer = new MutationObserver(() => {
      if (host.isConnected) return;
      const now = Date.now();
      if (now - restoreWindow > 1000) { restoreCount = 0; restoreWindow = now; }
      if (++restoreCount <= 5 && document.documentElement && !host.isConnected) {
        setHostImportantStyles(host);
        document.documentElement.appendChild(host);
        if (!dialog.open) dialog.showModal();
      }
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });

    const destroy = () => {
      observer.disconnect();
      document.removeEventListener('keydown', onKeydown, true);
      host.remove();
      if (active && active.host === host) active = null;
    };
    active = { host, destroy };
    queueMicrotask(() => dialog.focus());
    return { destroy, hostId: HOST_ID };
  }

  // In a real MV3 extension this API lives in the isolated content-script world.
  Object.defineProperty(window, 'AletheorWarningOverlay', {
    configurable: true,
    value: Object.freeze({ mount, destroy: () => active && active.destroy() })
  });
})();
