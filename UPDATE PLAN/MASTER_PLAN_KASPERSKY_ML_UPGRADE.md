# KASPERSKY-GRADE ML ARCHITECTURE UPGRADE — MASTER ROADMAP
> **Tài liệu:** Lộ trình tổng thể chuyển đổi mô hình Machine Learning của Aletheor AI đạt chuẩn công nghiệp quốc tế (Kaspersky Web Protection Parity).  
> **Thư mục lưu trữ:** `C:\Users\Administrator\Downloads\`  
> **Tác giả:** Kilo (Antigravity Senior Security Engineering Team)  
> **Ngày lập:** 28-10-2026

---

## 1. MỤC TIÊU VÀ TIÊU CHÍ ĐÁNH GIÁ ĐẠT CHUẨN KASPERSKY

Để một mô hình phân loại trang web lừa đảo (Anti-Phishing ML Model) đủ tiêu chuẩn vận hành thương mại ở cấp độ Kaspersky, mô hình phải vượt qua các chỉ số kiểm chuẩn ngặt nghèo sau:

| Tiêu chuẩn kỹ thuật | Chỉ số mục tiêu | Ý nghĩa nghiệp vụ |
|---|:---:|---|
| **Tỷ lệ báo nhầm (False Positive Rate - FPR)** | **$< 0.001\%$ (1 / 100.000)** | Tuyệt đối không chặn nhầm website chính thống của người dùng. Đây là tiêu chí sống còn của Kaspersky. |
| **Độ phủ lừa đảo (True Positive Rate / Recall)** | **$> 98.5\%$** | Bắt trọn hầu hết các chiến dịch phishing zero-day chưa xuất hiện trên Blacklist. |
| **Độ trễ suy luận (Inference Latency - CPU)** | **$< 2.0 \text{ ms}$** | Chạy mượt mà trên CPU laptop/server phổ thông, không yêu cầu GPU. |
| **Dung lượng mô hình đóng gói** | **$< 25 \text{ MB}$** | Phù hợp triển khai Docker container siêu nhẹ hoặc nhúng trực tiếp. |
| **Kháng tấn công đối kháng (Adversarial Robustness)** | **$> 95.0\%$** | Chống lại các kỹ thuật lẩn trốn: Formless inputs, SVG cloaking, BitB, Cyrillic IDN, CSS hidden overlay. |

---

## 2. MA TRẬN 5 KẾ HOẠCH NÂNG CẤP ĐỘC LẬP (MODULAR UPGRADE PLANS)

Hệ thống được module hóa thành **5 kế hoạch thành phần độc lập**. Mỗi module có mã nguồn, pipeline dữ liệu, bài kiểm thử riêng biệt và có thể thực thi tuần tự hoặc song song bởi các nhóm kỹ thuật:

```
┌───────────────────────────────────────────────────────────────────────────────────┐
│              MASTER_PLAN_KASPERSKY_ML_UPGRADE.md (Bản kế hoạch mẹ)                 │
└────────────────────────────────────────┬──────────────────────────────────────────┘
                                         │
         ┌───────────────────────────────┼───────────────────────────────┐
         ▼                               ▼                               ▼
┌─────────────────────────┐ ┌─────────────────────────┐ ┌─────────────────────────┐
│ PLAN 01:                │ │ PLAN 02:                │ │ PLAN 03:                │
│ Thu thập & Lưu trữ      │ │ Khai thác Mẫu sạch      │ │ Bóc tách Không gian     │
│ 200.000+ Mẫu Độc hại    │ │ Phức tạp (500k Mẫu      │ │ Đặc trưng 120 chiều     │
│ Thực tế (Phishing Feeds)│ │ Tranco + Hard Negatives)│ │ Multi-Modal Features    │
└────────┬────────────────┘ └────────────┬────────────┘ └────────────┬────────────┘
         │                               │                           │
         └───────────────────────┬───────┴───────────────────────────┘
                                 ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ PLAN 04: Huấn luyện Mô hình Phễu (Cascaded LightGBM + Asymmetric Cost Loss)       │
└────────────────────────────────────────┬──────────────────────────────────────────┘
                                         │
                                         ▼
┌───────────────────────────────────────────────────────────────────────────────────┐
│ PLAN 05: Đóng gói ONNX Runtime SIMD & Vòng lặp Học liên tục (Active Learning)     │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### Danh mục các tệp kế hoạch chi tiết trong thư mục Downloads:
1. `PLAN_01_MALICIOUS_DATASET_MINING.md`: Quy trình tự động thu thập, kiểm chứng, chụp ảnh DOM Snapshot và lưu trữ 200.000+ mẫu lừa đảo thực chiến từ các feed quốc tế.
2. `PLAN_02_BENIGN_HARD_NEGATIVE_MINING.md`: Khai thác 500.000+ mẫu web sạch phân tầng từ Tranco kết hợp bộ "Hard Negatives" (các trang web phức tạp dễ gây báo nhầm).
3. `PLAN_03_120_DIMENSION_FEATURE_ENGINEERING.md`: Đặc tả thuật toán và mã nguồn trích xuất 120 đặc trưng (Lexical, DOM Graph, Visual Favicon, Network/SSL).
4. `PLAN_04_MODEL_TRAINING_AND_CALIBRATION.md`: Kỹ thuật huấn luyện LightGBM/CatBoost với hàm mất mát bất đối xứng ($C_{FP} = 500 \times C_{FN}$) và hiệu chuẩn xác suất Isotonic Regression.
5. `PLAN_05_ONNX_RUNTIME_AND_INFERENCE_OPTIMIZATION.md`: Biên dịch sang ONNX Runtime C++ SIMD (<1.5ms) và xây dựng vòng lặp Active Learning tự động cập nhật khi xuất hiện biến thể mới.

---

## 3. THỜI GIAN BIỂU VÀ DỰ TOÁN KỸ THUẬT

| Kế hoạch | Thời lượng ước tính | Đầu ra kỹ thuật | Tiêu chí nghiệm thu |
|---|:---:|---|---|
| **Module 01** | 2 - 3 ngày | `malicious_telemetry.parquet` (200k mẫu có DOM) | 100% mẫu có URL + HTML DOM snapshot xác thực còn sống |
| **Module 02** | 2 ngày | `benign_hard_negatives.parquet` (500k mẫu) | 0 mẫu chết, 50k mẫu hard negatives (login SPAs, gov, edu) |
| **Module 03** | 3 ngày | `feature_extractor.py` (120 dimensions) | Thời gian bóc tách vector đặc trưng $< 15\text{ ms}$/trang |
| **Module 04** | 2 ngày | `model_v2_kaspersky.onnx` + Audit Metrics | FPR $< 0.001\%$, AUC $> 0.998$, Recall $> 98.5\%$ |
| **Module 05** | 1 ngày | `onnx_inference_engine.py` + Benchmark | Độ trễ suy luận $< 1.5\text{ ms}$, tương thích 100% với FastAPI |

Tất cả các bản kế hoạch chi tiết được lưu trữ đầy đủ trong thư mục `C:\Users\Administrator\Downloads\`.
