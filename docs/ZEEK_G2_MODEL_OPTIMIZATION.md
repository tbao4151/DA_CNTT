# Nghiên cứu tối ưu mô hình Zeek G2 · Mất cân bằng lớp, cửa sổ thời gian nhân quả và domain shift

Tài liệu tóm tắt thực nghiệm ngoại tuyến cho cổng **G2** theo [Kế hoạch tổng thể v1.1](DA005_MASTER_PLAN.md). Tất cả tiền xử lý, trọng số lớp, siêu tham số và ngưỡng quyết định chỉ được chọn trên `TRAIN` (`4.663` flow) và `VALIDATION` (`3.661` flow). Tập `TEST` (`4.660` flow, tỷ lệ Attack `0,30%`) và capture chuyển miền mở rộng `8-1` (`10.403` flow) chỉ được đánh giá một lần sau khi khóa cấu hình. Kết quả chi tiết lưu tại [zeek_g2_model_optimization_20261129.json](../reports/zeek_g2_model_optimization_20261129.json).

## 1. Đặc trưng cửa sổ thời gian nhân quả (60 giây)

Ngoài 7 đặc trưng cơ bản không phụ thuộc số hiệu cổng (`proto`, `service`, `duration_s`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`), mô-đun [temporal_window.py](../src/blue_team_ai/temporal_window.py) bổ sung 6 đặc trưng chỉ sử dụng các kết nối đã quan sát của cùng IP nguồn trong cửa sổ `[t - 60s, t]` (tuyệt đối không dùng dữ liệu tương lai, UID hay nhãn):

- `win_orig_flow_count_60s`: số flow gần đây từ cùng `src_ip`.
- `win_orig_unique_dst_ip_60s`: số IP đích phân biệt trong cửa sổ 60s.
- `win_orig_unique_dst_port_60s`: số port đích phân biệt trong cửa sổ 60s.
- `win_orig_zero_resp_ratio_60s`: tỷ lệ flow có `resp_pkts == 0`.
- `win_orig_tcp_zero_resp_ratio_60s`: tỷ lệ flow TCP không có gói phản hồi.
- `win_orig_mean_orig_bytes_60s`: trung bình `orig_bytes` trong cửa sổ 60s.

## 2. Kết quả so sánh trên TEST held-out, capture 8-1 và kiểm chứng domain shift

| Mô hình / Rule | Ngưỡng (Val) | TEST F1 | TEST Precision | TEST Recall | TEST FPR | TEST PR-AUC | TEST ROC-AUC | External 8-1 F1 | Unseen Benign Somfy-01 FP | VMware Benign Domain-Shift FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule: `TCP & resp_pkts=0` | 0,50 | 0,1600 | 0,0901 | 0,7143 | 0,0217 | 0,0652 | 0,8463 | 1,0000 | 0/130 (0,0%) | 30/37 (81,1%) |
| Rule: `+ win_count>=3` | 0,50 | 0,1818 | 0,1042 | 0,7143 | 0,0185 | 0,0753 | 0,8479 | 0,9999 | 0/130 (0,0%) | 12/37 (32,4%) |
| LR v1 (9 feat, balanced) | 0,40 | 0,0756 | 0,0397 | 0,7857 | 0,0573 | 0,0236 | 0,7508 | 0,9999 | 9/130 (6,9%) | 31/37 (83,8%) |
| LR v1 (7 feat portless) | 0,50 | 0,0952 | 0,0507 | 0,7857 | 0,0443 | 0,0389 | 0,7679 | 0,9999 | 0/130 (0,0%) | 30/37 (81,1%) |
| LR + 6 Causal Window (13 feat, `C=0.2`) | 0,25 | **0,2174** | **0,1282** | 0,7143 | **0,0146** | **0,1818** | **0,9777** | 0,9562 | 1/130 (0,8%) | 32/37 (86,5%) |
| RF + 6 Causal Window (13 feat, `cw=1:10`) | 0,25 | 0,0398 | 0,0211 | 0,3571 | 0,0499 | 0,0995 | 0,9332 | 0,9934 | 59/130 (45,4%) | 32/37 (86,5%) |

## 3. Phân tích lỗi và kết luận khoa học

1. **Tác động của đặc trưng cửa sổ thời gian nhân quả**: So với baseline Logistic Regression 9 đặc trưng (`F1=0,0756`, `FPR=5,73%`, `PR-AUC=0,0236`), việc bỏ port kết hợp 6 đặc trưng cửa sổ 60s và hiệu chỉnh regularization (`C=0,2`, `class_weight="balanced"`) tăng TEST Precision gấp `3,23x` (`12,82%`), giảm FPR xuống `1,46%` (`68` FP thay vì `266`), tăng PR-AUC gấp `7,70x` (`0,1818`) và vượt hai rule không dùng AI về TEST F1, PR-AUC và ROC-AUC (`0,9777`).
2. **Hạn chế của Random Forest khi mất cân bằng mạnh và khác kịch bản**: Dù đạt ROC-AUC cao trên TEST (`0,9332`), mô hình cây phi tuyến nhạy cảm với ngưỡng cố định từ validation (`Recall=35,71%`, `Somfy-01 FP=45,4%`).
3. **Domain shift sang VMware Host-only**: Trên 37 flow sạch tổng hợp từ 5 snapshot duy nhất của VMware Host-only, toàn bộ mô hình học từ IoT-23 vẫn có tỷ lệ cảnh báo nhầm `81%–86%`. Điều này khẳng định câu hỏi nghiên cứu **RQ3**: không thể dùng trực tiếp mô hình công khai làm bộ phát hiện chính thức trong lab VMware khi chưa hiệu chỉnh theo phân phối nền của môi trường mục tiêu. Do đó, giữ nguyên artifact JSON-only v1 trong pipeline live để minh họa thực thi an toàn dưới nhãn `public_corpus_research_domain_shift`, không tuyên bố đạt FPR sản xuất.
