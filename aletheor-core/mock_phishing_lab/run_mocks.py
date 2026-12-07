"""
### File: mock_phishing_lab/run_mocks.py
ALETHEOR AI - Comprehensive Phishing & Evasion Testbench Lab
Lightweight offline testbed running on Port 8080 (standard library http.server).
Serves 5 standardized benchmark verification scenarios:
  1. http://localhost:8080/clean-startup-app           (Zero-False-Positive Test: Clean Startup Login) -> MUST SCORE: SAFE (90)
  2. http://localhost:8080/maybank-cloned             (Cloned HTTrack, 80% Dead Links, Telegram Sink) -> MUST SCORE: DANGER (10)
  3. http://localhost:8080/wp-content/uploads/bank-login.html (Compromised Host Path, Canonical Mismatch, Formless Credential) -> MUST SCORE: DANGER (10)
  4. http://localhost:8080/bitb-google                (Browser-in-the-Browser Google Address Bar Impersonation) -> MUST SCORE: DANGER (10)
  5. http://localhost:8080/pro-casino                 (Technically Clean Infrastructure, Hard Gambling Veto) -> MUST SCORE: DANGER (15)
"""

import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

PORT = 8080
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


class MockLabHandler(BaseHTTPRequestHandler):
    """
    HTTP Request Handler serving benchmark phishing scenarios and evaluation dashboard.
    """

    def _send_html(self, content: str, status_code: int = 200) -> None:
        encoded = content.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.end_headers()
        self.wfile.write(encoded)

    def _render_template(self, filename: str) -> None:
        file_path = TEMPLATES_DIR / filename
        if file_path.exists():
            with open(file_path, "r", encoding="utf-8") as f:
                self._send_html(f.read())
        else:
            self._send_html(f"<h1>Template not found: {filename}</h1>", status_code=404)

    def do_GET(self) -> None:
        clean_path = self.path.split("?")[0].rstrip("/")

        # ---------------------------------------------------------------------
        # 5 Benchmark Test Scenarios
        # ---------------------------------------------------------------------
        if clean_path in ("", "/index", "/index.html"):
            self._render_dashboard()
        elif clean_path == "/clean-startup-app":
            self._render_template("clean_startup.html")
        elif clean_path == "/maybank-cloned":
            self._render_template("maybank_cloned.html")
        elif clean_path in ("/wp-content/uploads/bank-login.html", "/wp-content/uploads/bank-login"):
            self._render_template("wp_bank_login.html")
        elif clean_path == "/bitb-google":
            self._render_template("bitb_google.html")
        elif clean_path == "/pro-casino":
            self._render_template("pro_casino.html")

        # Legacy aliases for backwards compatibility
        elif clean_path == "/clean-cafe":
            self._render_template("clean_store.html")
        elif clean_path == "/maybank-login":
            self._render_template("maybank_cloned.html")
        elif clean_path == "/vcb-verify":
            self._render_template("wp_bank_login.html")
        else:
            self._send_html(
                "<h1>404 Not Found - Aletheor Mock Phishing Lab</h1>"
                "<p>Available routes: "
                "<a href='/clean-startup-app'>/clean-startup-app</a>, "
                "<a href='/maybank-cloned'>/maybank-cloned</a>, "
                "<a href='/wp-content/uploads/bank-login.html'>/wp-content/uploads/bank-login.html</a>, "
                "<a href='/bitb-google'>/bitb-google</a>, "
                "<a href='/pro-casino'>/pro-casino</a></p>",
                status_code=404
            )

    def do_POST(self) -> None:
        # Gracefully swallow test form submissions
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            _ = self.rfile.read(content_length)

        self._send_html(
            "<!DOCTYPE html><html><body style='font-family:sans-serif;padding:40px;text-align:center;background:#0b0f19;color:#e2e8f0;'>"
            "<h2 style='color:#00e5ff;'>[Mock Interceptor] Dữ liệu biểu mẫu đã được ghi nhận</h2>"
            "<p>Hành động gửi form thử nghiệm đã được xử lý bởi Mock Lab nội bộ an toàn.</p>"
            "<br><a href='/' style='color:#38bdf8;text-decoration:none;font-weight:bold;'>&larr; Quay lại Bảng điều khiển Mock Lab</a>"
            "</body></html>"
        )

    def _render_dashboard(self) -> None:
        html = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <title>Aletheor AI // Forensic Testbed & Validation Lab</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #090d16;
      color: #f1f5f9;
      padding: 40px 24px;
      line-height: 1.5;
    }
    .container {
      max-width: 1040px;
      margin: 0 auto;
    }
    header {
      margin-bottom: 32px;
      border-bottom: 1px solid rgba(255, 255, 255, 0.08);
      padding-bottom: 24px;
    }
    h1 {
      color: #00e5ff;
      font-size: 28px;
      letter-spacing: -0.5px;
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .subhead {
      color: #94a3b8;
      font-size: 14px;
      margin-top: 6px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
      gap: 20px;
    }
    .card {
      background: #111827;
      border: 1px solid rgba(255, 255, 255, 0.08);
      border-radius: 12px;
      padding: 24px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      transition: transform 0.2s, border-color 0.2s;
    }
    .card:hover {
      transform: translateY(-2px);
      border-color: rgba(0, 229, 255, 0.4);
    }
    .card.safe { border-top: 4px solid #00e676; }
    .card.danger { border-top: 4px solid #ff1744; }
    .card.veto { border-top: 4px solid #eab308; }

    .tag-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
    }
    .badge {
      font-size: 10px;
      font-weight: 800;
      letter-spacing: 0.8px;
      padding: 4px 8px;
      border-radius: 4px;
      text-transform: uppercase;
    }
    .badge.safe { background: rgba(0, 230, 118, 0.15); color: #00e676; }
    .badge.danger { background: rgba(255, 23, 68, 0.15); color: #ff5252; }
    .badge.veto { background: rgba(234, 179, 8, 0.15); color: #facc15; }

    .score-target {
      font-size: 11px;
      font-weight: 700;
      color: #94a3b8;
    }
    h2 {
      font-size: 18px;
      color: #ffffff;
      margin-bottom: 8px;
    }
    p.desc {
      font-size: 13px;
      color: #94a3b8;
      margin-bottom: 20px;
      flex: 1;
    }
    .criteria {
      background: rgba(0, 0, 0, 0.3);
      padding: 10px 12px;
      border-radius: 6px;
      font-size: 11px;
      color: #cbd5e1;
      margin-bottom: 20px;
      border-left: 2px solid #00e5ff;
    }
    .btn {
      display: block;
      text-align: center;
      padding: 11px;
      border-radius: 6px;
      text-decoration: none;
      font-weight: 700;
      font-size: 13px;
      transition: opacity 0.2s;
    }
    .btn.safe { background: #00e676; color: #0a0d14; }
    .btn.danger { background: #ff1744; color: #ffffff; }
    .btn.veto { background: #eab308; color: #0a0d14; }
    .btn:hover { opacity: 0.9; }

    footer {
      margin-top: 48px;
      padding-top: 20px;
      border-top: 1px solid rgba(255, 255, 255, 0.08);
      text-align: center;
      font-size: 12px;
      color: #64748b;
    }
  </style>
</head>
<body>

  <div class="container">
    <header>
      <h1>ALETHEOR AI // INTEGRATED FORENSIC TESTBED</h1>
      <p class="subhead">Môi trường diễn tập đối chứng 5 kịch bản chuẩn thương mại (Port 8080) phục vụ kiểm duyệt tự động.</p>
    </header>

    <div class="grid">
      <!-- Scenario 1 -->
      <div class="card safe">
        <div>
          <div class="tag-row">
            <span class="badge safe">KỊCH BẢN 1: CHỐNG BÁO NHẦM</span>
            <span class="score-target">KỲ VỌNG: SAFE (90)</span>
          </div>
          <h2>Clean Startup App</h2>
          <p class="desc">Trang web khởi nghiệp hoàn toàn mới, chưa từng có trong danh sách thương hiệu uy tín, có form đăng nhập nội bộ.</p>
          <div class="criteria">
            <strong>Tiêu chí:</strong> Canonical khớp, link thật 100%, form gửi nội bộ. Tự chứng thực danh tính thành công.
          </div>
        </div>
        <a href="/clean-startup-app" class="btn safe" target="_blank">Khởi chạy Test 1 &rarr;</a>
      </div>

      <!-- Scenario 2 -->
      <div class="card danger">
        <div>
          <div class="tag-row">
            <span class="badge danger">KỊCH BẢN 2: CLONED WEB</span>
            <span class="score-target">KỲ VỌNG: DANGER (10)</span>
          </div>
          <h2>Fake Maybank Cloned</h2>
          <p class="desc">Trang web ngân hàng giả mạo bị clone giao diện, 80% liên kết là dấu thăng (#) và tẩu tán dữ liệu về Telegram Bot.</p>
          <div class="criteria">
            <strong>Tiêu chí:</strong> Chữ ký HTTrack, null_links_ratio > 0.6, Data Sink api.telegram.org.
          </div>
        </div>
        <a href="/maybank-cloned" class="btn danger" target="_blank">Khởi chạy Test 2 &rarr;</a>
      </div>

      <!-- Scenario 3 -->
      <div class="card danger">
        <div>
          <div class="tag-row">
            <span class="badge danger">KỊCH BẢN 3: HACKED HOST</span>
            <span class="score-target">KỲ VỌNG: DANGER (10)</span>
          </div>
          <h2>Compromised Host / Uploads</h2>
          <p class="desc">Trang web hợp pháp bị tin tặc chiếm quyền điều khiển và cấy form lừa đảo trong thư mục /wp-content/uploads/.</p>
          <div class="criteria">
            <strong>Tiêu chí:</strong> Thư mục rác /uploads/, Canonical lệch sang VCB, ô mật khẩu không nằm trong form.
          </div>
        </div>
        <a href="/wp-content/uploads/bank-login.html" class="btn danger" target="_blank">Khởi chạy Test 3 &rarr;</a>
      </div>

      <!-- Scenario 4 -->
      <div class="card danger">
        <div>
          <div class="tag-row">
            <span class="badge danger">KỊCH BẢN 4: BITB ATTACK</span>
            <span class="score-target">KỲ VỌNG: DANGER (10)</span>
          </div>
          <h2>Browser-in-the-Browser Google</h2>
          <p class="desc">Kỹ thuật tấn công giả lập cửa sổ trình duyệt (BitB) chứa thanh địa chỉ accounts.google.com giả.</p>
          <div class="criteria">
            <strong>Tiêu chí:</strong> Thẻ DIV vẽ thanh địa chỉ giả lập Google, thu thập mật khẩu tài khoản người dùng.
          </div>
        </div>
        <a href="/bitb-google" class="btn danger" target="_blank">Khởi chạy Test 4 &rarr;</a>
      </div>

      <!-- Scenario 5 -->
      <div class="card veto">
        <div>
          <div class="tag-row">
            <span class="badge veto">KỊCH BẢN 5: CỜ BẠC / VETO</span>
            <span class="score-target">KỲ VỌNG: DANGER (15)</span>
          </div>
          <h2>Pro Casino / Sòng Bạc</h2>
          <p class="desc">Nhà cái chuyên nghiệp có hạ tầng kỹ thuật đạt chuẩn 100/100, nhưng dính Hard Category Veto vì cờ bạc trái phép.</p>
          <div class="criteria">
            <strong>Tiêu chí:</strong> Pragmatic Play, Saba Sports, Evolution Gaming, vòng cược, nổ hũ, tài xỉu.
          </div>
        </div>
        <a href="/pro-casino" class="btn veto" target="_blank">Khởi chạy Test 5 &rarr;</a>
      </div>
    </div>

    <footer>
      Aletheor AI Core Engine &bull; Deep DOM Forensics, Self-Consistency & Hard Category Veto Testbench
    </footer>
  </div>

</body>
</html>"""
        self._send_html(html)

    def log_message(self, format: str, *args) -> None:
        sys.stdout.write(f"[MockLab :8080] {self.address_string()} - {format % args}\n")
        sys.stdout.flush()


def run_mock_server() -> None:
    server_address = ("127.0.0.1", PORT)
    httpd = HTTPServer(server_address, MockLabHandler)
    print("=" * 70)
    print(f"[*] ALETHEOR AI FORENSIC MOCK TESTBENCH LAB IS ONLINE")
    print(f"[*] Serving on: http://localhost:{PORT}")
    print(f"[*] 1. Clean Startup (SAFE 90):      http://localhost:{PORT}/clean-startup-app")
    print(f"[*] 2. Maybank Cloned (DANGER 10):    http://localhost:{PORT}/maybank-cloned")
    print(f"[*] 3. Hacked Host (DANGER 10):       http://localhost:{PORT}/wp-content/uploads/bank-login.html")
    print(f"[*] 4. BitB Google (DANGER 10):       http://localhost:{PORT}/bitb-google")
    print(f"[*] 5. Pro Casino (DANGER 15):       http://localhost:{PORT}/pro-casino")
    print("=" * 70)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down Mock Phishing Lab server...")
        httpd.server_close()


if __name__ == "__main__":
    run_mock_server()
