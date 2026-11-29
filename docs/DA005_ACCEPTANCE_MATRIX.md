# DA005 · Ma trận Nghiệm thu, Số liệu Kiểm chứng & Giới hạn (G0–G7)

Tài liệu đối chiếu trung thực hiện trạng đề tài **DA005 — SENTINEL LAB** với [Kế hoạch tổng thể v1.1](DA005_MASTER_PLAN.md), phân tách rõ kết quả kiểm thử phần mềm (`SYNTHETIC`), đánh giá tập công khai (`OFFLINE_CORPUS`), telemetry bình thường thực tế (`REAL_BENIGN_TELEMETRY_PASS`) và các hạng mục còn chờ thực nghiệm có nhãn độc lập (`PENDING_STUDENT_EVIDENCE`).

---

## 1. Bảng tổng hợp cổng nghiệm thu G0–G7 (Master Plan v1.1)

| Cổng | Nội dung theo Master Plan v1.1 | Trạng thái | Bằng chứng xác minh trực tiếp | Điều kiện còn lại để đóng hoàn toàn |
|---|---|---|---|---|
| **G0** | Nghiên cứu lý thuyết SIEM/SOC và khóa phạm vi | `PARTIAL` | [DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md) v1.1, [DA005_SYSTEM_ARCHITECTURE.md](DA005_SYSTEM_ARCHITECTURE.md), [DA005_LAB_EXPERIMENT_GUIDE.md](DA005_LAB_EXPERIMENT_GUIDE.md). | Ký xác nhận chính thức của nhóm 2 sinh viên và GVHD. |
| **G1** | Dữ liệu chuẩn `conn.log`, schema, provenance và phân hoạch | `PARTIAL` | Provenance 6 capture CTU IoT-23 (`manifest_sha256=940d974...`), capture ngoại lai `8-1` (`10.403` flow), `Somfy-01` (`130` flow), và 3 phiên bình thường VMware sau sửa checksum (`45` flow). | Thu thập và gắn nhãn độc lập bởi 2 người cho bộ dữ liệu nhiều phiên bao gồm cả lưu lượng tấn công lab G6 (`PENDING_STUDENT_EVIDENCE`). |
| **G2** | Baseline và cải thiện mô hình AI | `PARTIAL` | Nghiên cứu 8 phương án trong [ZEEK_V5_DOMAIN_SHIFT_AND_ADAPTATION.md](ZEEK_V5_DOMAIN_SHIFT_AND_ADAPTATION.md) và [ZEEK_G2_MODEL_OPTIMIZATION.md](ZEEK_G2_MODEL_OPTIMIZATION.md); mô hình causal-window 13 đặc trưng thích nghi miền hạ cảnh báo giả trên `benign-heldout-03` xuống `0/16` và trên phiên live xuống `0/5`. | Xác minh `Attack Recall` của v2 trên lưu lượng tấn công lab G6 trước khi bỏ trạng thái `experimental`. |
| **G3** | Live ingestion tăng dần, rotation, restart, dedup & sensor health | `PASS` | Đọc trực tiếp `/opt/zeek/logs/current/conn.log` qua helper tối thiểu quyền `/usr/local/sbin/da005-read-zeek-conn`, `redef ignore_checksums = T;`, `sensor_health.py` (`HEALTHY`), cùng kiểm thử rotation/restart/rollback tự động. | — |
| **G4** | Live inference & cảnh báo có chứng cứ | `PASS` *(v1 fallback / v2 experimental)* | SQLite `Journal` tự động suy luận trên log mới không nhãn, lưu SHA-256 chứng cứ và `correlation_group`; hỗ trợ cả v1 mặc định và v2 causal-window với `max_abs_diff = 0,0` giữa offline và online. | Phê duyệt nâng cấp v2 thành mặc định sau G6. |
| **G5** | Quy trình SOC tích hợp & giao diện | `PASS` | `/vmware-session` hoàn chỉnh quy trình 9 bước, Sensor Health Check, phân biệt 4 chế độ, tìm UID, lọc ứng viên, triage thủ công `Unclassified`, reload bền vững, STOP và xuất JSON xác minh SHA-256. | — |
| **G6** | Đánh giá thực nghiệm lab độc lập | `READY_FOR_OPERATOR_EXECUTION` / `PENDING_STUDENT_EVIDENCE` | Hạ tầng thực nghiệm Host-only, telemetry bình thường trực tiếp, giao thức `init-session`, xuất mẫu mù 2 người `export-blinded`, liên kết `UID`/`correlation_group` và `evaluate-session` đã kiểm chứng. | Người vận hành thực hiện phiên tấn công được cấp phép + đối chứng bình thường, cùng 2 người gắn nhãn mù độc lập (`final_labels.json`). |
| **G7** | Nghiệm thu hệ thống, kiểm thử, tài liệu và demo | `PARTIAL` | Full Windows regression `2.282 passed, 16 skipped`, GitHub Actions CI xanh, Next.js build sạch `11/11` route, Chrome E2E live v2 và đầy đủ bộ Runbook/Architecture/Guide. | Hoàn tất phiên demo thực nghiệm G6 và viết báo cáo khóa luận / đồ án nộp hội đồng. |

---

## 2. Kết quả Benchmark Ngoại tuyến & Kiểm chứng Live Bình thường

### 2.1. So sánh mô hình trên tập chuẩn IoT-23 & tập VMware giữ kín ([zeek_v5_domain_adaptation_20261129.json](../reports/zeek_v5_domain_adaptation_20261129.json))

*Lưu ý: Tập `eTEST` (`4.660` flow, `14` Attack) từng được xem ở giai đoạn V3 nên được đánh dấu là `exploratory_previously_inspected_test`. Tập `benign-heldout-03` (`16` flow), `External 8-1` (`10.403` flow) và `Somfy-01` (`130` flow) giữ kín hoàn toàn khi huấn luyện và chọn ngưỡng.*

| Phương án | Ngưỡng | VAL PR-AUC | eTEST F1 | eTEST Precision / Recall / FPR | External 8-1 F1 | Somfy-01 FP | Held-out VMware benign FP |
|---|---:|---:|---:|---|---:|---:|---:|
| Rule: `TCP & resp_pkts=0` | 0,50 | 0,8133 | 0,1600 | 0,0901 / 0,7143 / 0,0217 | 1,0000 | 0/130 | 0/16 |
| Rule: `+ win_count>=3` | 0,50 | 0,7511 | 0,1818 | 0,1042 / 0,7143 / 0,0185 | 0,9999 | 0/130 | 0/16 |
| LR v1 Baseline (9 đặc trưng) | 0,40 | 0,0557 | 0,0756 | 0,0397 / 0,7857 / 0,0573 | 0,9999 | 9/130 | **6/16 (37,5%)** |
| LR Causal Window (13 đặc trưng) | 0,25 | 0,2647 | 0,2174 | 0,1282 / 0,7143 / 0,0146 | 0,9562 | 1/130 | 1/16 (6,25%) |
| LR 13 đặc trưng + Platt Calibrated | 0,50 | 0,2647 | 0,2041 | 0,1429 / 0,3571 / 0,0065 | 1,0000 | 1/130 | **0/16 (0,0%)** |
| LR 13 đặc trưng Domain-Adapted (v2) | 0,25* | **0,3584** | **0,2381** | **0,1429** / 0,7143 / **0,0129** | 0,9562 | 1/130 | **0/16 (0,0%)** |
| Random Forest (13 đặc trưng) | 0,25 | 0,2101 | 0,0424 | 0,0225 / 0,3571 / 0,0467 | 0,9934 | 45/130 | 1/16 (6,25%) |
| Isolation Forest (benign-only) | 0,7162 | 0,0946 | 0,0723 | 0,0435 / 0,2143 / 0,0142 | 0,0000 | 1/130 | 2/16 (12,5%) |

*\*Ngưỡng `0,25` trong grid `THRESHOLDS` của V5-1; bản export JSON-only `export_zeek_causal_v2_model.py` mở rộng lưới `EXPERIMENTAL_THRESHOLDS` từ `0,15` chọn được `0,15` trên `VALIDATION` thỏa ràng buộc `FPR <= 0,05`.*

### 2.2. Đối chứng trực tiếp v1 vs v2 trên lưu lượng bình thường VMware sống ([vmware_v2_live_validation_20261129.json](../reports/vmware_v2_live_validation_20261129.json))

| Chỉ tiêu đo trên cùng `5` flow Host-only trực tiếp | v1 Fallback (`6b301da...`) | v2 Domain-Adapted Experimental (`05cde049...`) |
|---|---:|---:|
| Ngưỡng hoạt động | `0,40` | `0,15` |
| Số ứng viên cảnh báo nhầm | **`5 / 5` (100%)** | **`0 / 5` (0%)** |
| Khoảng điểm xác suất (`min` – `median` – `max`) | `0,7435` – `0,7657` – `0,9926` | `0,0028` – `0,0044` – `0,0101` |
| Thời gian suy luận AI thuần (trung vị / tối đa) | — | `0,0966 ms` / `0,1854 ms` |
| Từ reader nhận log đến lưu cảnh báo (trung vị) | — | `31,001 ms` |
| Sai lệch điểm offline vs continuous online | — | **`0,0` (khớp tuyệt đối)** |
| Trạng thái bộ nhớ causal window | Không áp dụng | `1` host, `5` flow, `436 B` JSON state, `18.600 B` peak Python memory |

---

## 3. Đối chiếu Tiêu chí Hoàn thành (Definition of Done)

- [x] Hiểu rõ phạm vi Mini-SIEM / Network Logs (`conn.log`) và kiến trúc SOC tách biệt.
- [x] Đánh giá dữ liệu chuẩn kèm làm sạch, schema, manifest SHA-256 và quy trình chống rò rỉ.
- [x] Đánh giá baseline và các biến thể trên held-out/external kèm phân tích lỗi & domain shift.
- [x] Sinh lưu lượng thực tế trong VMware Host-only, tự động ghi nhận Zeek `conn.log`.
- [x] Live ingestion không cần nạp file thủ công; kiểm chứng restart/rotation/checkpoint/dedup.
- [x] Suy luận tự động không nhận ground truth từ Red Team hoặc kịch bản.
- [x] Cảnh báo tự động kèm chuỗi chứng cứ SHA-256, chống trùng và phân biệt điểm AI với `Unclassified`.
- [ ] **Phiên đối chứng bình thường + thực nghiệm tấn công có phép với 2 người gán nhãn độc lập (`G6 PENDING_STUDENT_EVIDENCE`)**.
- [ ] **Đo Precision/Recall/F1/FPR và detection latency thực tế trên phiên tấn công lab có nhãn G6** *(hạ tầng công cụ và quy trình đã kiểm chứng bằng synthetic fixture)*.
- [x] Kiểm thử Dashboard START/STOP, Sensor Health, reload persistence, triage và báo cáo SHA-256.
- [x] Đầy đủ launcher tiền kiểm, full Python regression (`2.282 passed, 16 skipped`), frontend build và CI.
- [x] Tài liệu kiến trúc, runbook demo và hướng dẫn thực nghiệm lab; **chờ hoàn thiện luận văn và bảo vệ hội đồng**.

---

## 4. Giới hạn bắt buộc công bố khi báo cáo

1. **Chưa chứng minh được Attack Recall trong VMware lab thực tế**: Tỷ lệ cảnh báo nhầm `0/5` (live) và `0/16` (held-out) chứng minh hiệu quả thích nghi miền trên nền lưu lượng bình thường, nhưng **không thay thế** cho đánh giá phát hiện tấn công thật tại cổng G6.
2. **Đánh đổi của `ignore_checksums = T`**: Thiết lập này bắt buộc để khắc phục lỗi `bad_resp_checksum` của virtual NIC VMware, đồng nghĩa Zeek không còn loại bỏ gói tin hỏng checksum lớp vận chuyển trên card mạng ảo này; do đó hệ thống chỉ được phép chạy trong mạng Host-only cô lập.
3. **Độ trễ phát hiện phụ thuộc Zeek**: Tốc độ suy luận AI dưới `0,2 ms`, nhưng tổng độ trễ từ lúc mở kết nối tới khi có cảnh báo (`~1,7–5,6 s`) phụ thuộc chủ yếu vào thời điểm đóng kết nối để Zeek ghi dòng `conn.log` và chu kỳ poll `1 s`.
