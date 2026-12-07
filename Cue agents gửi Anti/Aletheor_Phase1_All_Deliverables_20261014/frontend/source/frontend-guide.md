# Aletheor Phase 1 — ghi chú bàn giao Frontend

## Tệp và phạm vi

- `warning-overlay.js`: mẫu warning overlay responsive, tiếng Việt, dùng Web Components/Shadow DOM, không tải font, ảnh hay thư viện ngoài.
- `demo.html`: trang giả lập tĩnh để xem warning UI cục bộ; không gọi mạng.
- Mẫu này không phải extension hoàn chỉnh, không tự gọi API chấm điểm, không tự phát hiện rủi ro và không thay thế quyết định từ Background/Backend.

## Cách giải thích cơ chế inject CSS/JS

Trong Manifest V3, Background Service Worker nhận kết quả phân tích và gửi thông điệp có cấu trúc đến content script phù hợp tab/frame. Content script chạy trong isolated world của trình duyệt; không đưa logic tin cậy vào `MAIN` world của trang. Từ content script, tạo host element và Shadow Root, thêm `<style>` cùng nội dung overlay vào Shadow DOM. Trang vẫn có thể thấy host ở light DOM, nhưng quy tắc CSS chọn phần tử của trang không đi xuyên qua Shadow Root để đổi các nút và nội dung bên trong.

Khởi tạo càng sớm càng tốt sau khi có quyết định block; dùng `chrome.scripting` hoặc khai báo content scripts trong manifest theo quyền đã được cấp. Nếu phải giám sát frame, khai báo rõ `all_frames`/`match_about_blank` phù hợp, chỉ yêu cầu `host_permissions` cần thiết và đánh giá riêng từng frame. Không giả định script ở top frame đọc được DOM của iframe cross-origin; inject content script vào frame được phép, hoặc báo “không kiểm tra được” khi thiếu quyền.

## Chống xung đột và giới hạn

Shadow DOM cô lập stylesheet và selector khỏi nội dung bên trong component; `:host` reset và style nội tuyến quan trọng giảm khả năng trang che host. `<dialog>.showModal()` đưa hộp thoại lên top layer của trình duyệt, cao hơn stacking context/z-index thông thường và chặn tương tác với tài liệu nền. MutationObserver trong mẫu chỉ khôi phục host tối đa 5 lần mỗi giây khi trang gỡ host, tránh vòng lặp vô hạn.

Đây là tăng độ bền UI, không phải ranh giới bảo mật tuyệt đối. Shadow DOM `closed` chỉ hạn chế truy cập tiện lợi, không giữ bí mật trước chính trang; website vẫn có thể điều hướng/tải lại tài liệu, thay đổi DOM, gây gián đoạn, hoặc khai thác lỗi trình duyệt. Extension không thể che thanh địa chỉ/nút Back, cũng không thay thế quyền cảnh báo do trình duyệt quản lý. Thực tế triển khai cần test nhiều engine, frame, fullscreen, SPA navigation và trạng thái tab.

## Giám sát DOM và riêng tư

Chỉ lấy structural metadata được allowlist trong contract: tag, thuộc tính `type` đã duyệt, quan hệ giữa form-control, bộ đếm/counter cấu trúc, frame origin và đích điều hướng. Với `form.action`/destination, mặc định chỉ lưu origin chuẩn hoá (scheme/host/port); loại path, userinfo, query, fragment và token khỏi payload/log. Chỉ giữ path pattern nếu được phê duyệt riêng và đã khử ID/token nhạy cảm; tuyệt đối không log URL đầy đủ. Không đọc text hiển thị, label, placeholder, `id`, `name`, nội dung ARIA tuỳ ý, `input.value`, `textarea.value`, giá trị `select`, clipboard, mật khẩu, mã OTP hoặc request body. Không ghi payload người dùng vào log.

Bản overlay này chỉ hiển thị `pageOrigin` đã chuẩn hoá, mã sự cố theo allowlist ký tự, mức độ và `reasonCodes`. Mỗi reason code được ánh xạ sang copy tĩnh nội bộ; không nhận text tuỳ ý từ DOM/backend để đưa lên UI. Reason code không biết hoặc thiếu coverage phải được xử lý là `UNKNOWN`/không an toàn ở tầng quyết định và không được dùng để quảng bá SAFE; UI dùng thông báo tĩnh fail-closed. Nội dung component vẫn được tạo bằng `textContent`, không nhúng chuỗi không tin cậy vào `innerHTML`/CSS. Luồng nhập text thủ công (nếu có trong một công cụ riêng) phải có consent, disclosure và retention riêng; không nhập nhằng nó với DOM monitor hoặc claim rằng không gửi text.

## Tích hợp gợi ý vào content script

```js
chrome.runtime.onMessage.addListener((message) => {
  if (message?.type !== "ALETHEOR_BLOCK") return;
  window.AletheorWarningOverlay?.mount({
    severity: message.severity === "CRITICAL" ? "CRITICAL" : "HIGH",
    pageOrigin: location.origin,
    incidentId: message.incidentId,
    reasonCodes: Array.isArray(message.reasonCodes) ? message.reasonCodes : [],
    onSafeExit: () => {
      // Content script không quản lý tab; gửi lệnh có schema cố định về Background.
      chrome.runtime.sendMessage({ type: "ALETHEOR_LEAVE_BLOCKED_PAGE" });
    }
  });
});
```

Background phải kiểm tra tab/frame sender, message type và quyền; chỉ dùng hành động rời trang đã định nghĩa sẵn, không nhận URL đích tuỳ ý từ trang. Trên Firefox, thay `chrome` bằng lớp tương thích phù hợp. Nút “Rời trang an toàn” trong mẫu dự phòng dùng `about:blank`; tích hợp thật nên xử lý bằng Background theo luồng điều hướng an toàn đã duyệt.

## Chạy demo và kiểm tra

Mở `demo.html` trong trình duyệt hoặc phục vụ thư mục bằng server cục bộ. Nút thoát ở demo chỉ đóng overlay mẫu và hiển thị thông báo giả lập; không điều hướng tới URL bên ngoài. Mã tham chiếu có thể không sao chép được khi mở `file://` do clipboard API cần secure context; khi đó demo hiện mã để chép thủ công.

Kiểm tra còn cần thực hiện khi tích hợp: Chrome/Edge/Firefox hỗ trợ MV3; keyboard/focus và screen reader; 320px, màn hình landscape thấp, zoom 200%; site CSS/reset mạnh; host bị xóa; SPA route change; iframe cùng/khác origin và quyền; nút Back/reload; bật/tắt `prefers-reduced-motion`; và xác minh extension không thu thập field values.
