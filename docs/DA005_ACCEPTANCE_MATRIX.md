# DA005 · Ma trận Nghiệm thu, Số liệu Kiểm chứng & Giới hạn (G0–G7)

Tài liệu đối chiếu trung thực hiện trạng baseline V10 và các mốc tích hợp V11–V12 của đề tài **DA005 — SENTINEL LAB** với tiêu chí Master Plan ([Kế hoạch tổng thể v1.4](DA005_MASTER_PLAN.md)), phân tách rõ kết quả kiểm thử phần mềm (`SYNTHETIC`), đánh giá tập công khai (`OFFLINE_CORPUS`), telemetry bình thường thực tế (`REAL_BENIGN_TELEMETRY_PASS`) và các hạng mục còn chờ thực nghiệm có nhãn độc lập (`PENDING_STUDENT_EVIDENCE`).

---

**Đối chiếu ngày 03/12/2026.** V11-6 đã lập manifest 395.773 flow, V11-7 đã khóa các mô hình và V12 đã tích hợp replay đa lớp. Ứng viên bỏ cổng trượt tiêu chí trung bình theo capture. G0/G1/G2/G7 PARTIAL, G3/G4/G5 PASS trong phạm vi kỹ thuật đã kiểm tra, G6 PENDING_STUDENT_EVIDENCE. Bảng V10 bên dưới giữ kết quả lịch sử. [Phép thử theo capture](../reports/v11_rc_subtype_benchmark.json)

## 1. Bảng tổng hợp cổng nghiệm thu G0–G7 (baseline V10, Master Plan v1.2)

| Cổng | Nội dung theo Master Plan v1.2 | Trạng thái | Bằng chứng xác minh trực tiếp | Điều kiện còn lại để đóng hoàn toàn |
|---|---|---|---|---|
| **G0** | Nghiên cứu lý thuyết SIEM/SOC và khóa phạm vi | `PARTIAL` | [DA005_MASTER_PLAN.md](DA005_MASTER_PLAN.md) v1.2, [DA005_SYSTEM_ARCHITECTURE.md](DA005_SYSTEM_ARCHITECTURE.md), [DA005_LAB_EXPERIMENT_GUIDE.md](DA005_LAB_EXPERIMENT_GUIDE.md). | Ký xác nhận chính thức của nhóm 2 sinh viên và GVHD. |
| **G1** | Dữ liệu chuẩn `conn.log`, schema, provenance và phân hoạch | `PARTIAL` | Provenance 6 capture CTU IoT-23 (`manifest_sha256=940d974...`), capture ngoại lai `8-1` (`10.403` flow), `Somfy-01` (`130` flow), và 3 phiên bình thường VMware sau sửa checksum (`45` flow). | Thu thập và gắn nhãn độc lập bởi 2 người cho bộ dữ liệu nhiều phiên bao gồm cả lưu lượng tấn công lab G6 (`PENDING_STUDENT_EVIDENCE`). |
| **G2** | Baseline và cải thiện mô hình AI | `PARTIAL` | [So sánh đăng ký trước trên 34-1](../reports/zeek_v8_paired_capture_eval.json), 23.145 flow, sáu phương án; phân tích lỗi hậu nghiệm theo nhãn [zeek_v8_34_1_error_by_label.json](../reports/zeek_v8_34_1_error_by_label.json) (`DDoS` chiếm `14.320/16.000` FN của v2). V8.1 giảm 809 FP và mất 5.160 TP so với v2. | Tiêu chí cải thiện đã khóa chưa đạt. Chờ kiểm chứng trên các phiên VMware có nhãn; giữ `v1` mặc định và `v2` opt-in thực nghiệm. |
| **G3** | Live ingestion tăng dần, rotation, restart, dedup & sensor health | `PASS` | Đọc trực tiếp `/opt/zeek/logs/current/conn.log` qua helper tối thiểu quyền `/usr/local/sbin/da005-read-zeek-conn`, `redef ignore_checksums = T;`, `sensor_health.py` (`HEALTHY`), cùng kiểm thử rotation/restart/rollback tự động. | — |
| **G4** | Live inference & cảnh báo có chứng cứ | `PASS` *(v1 fallback / v2 experimental)* | SQLite `Journal` tự động suy luận trên log mới không nhãn, lưu SHA-256 chứng cứ và `correlation_group`; hỗ trợ cả v1 mặc định và v2 causal-window với `max_abs_diff = 0,0` giữa offline và online. | Phê duyệt nâng cấp v2 thành mặc định sau G6. |
| **G5** | Quy trình SOC tích hợp & giao diện | `PASS` | `/vmware-session` hoàn chỉnh quy trình 9 bước, Sensor Health Check, phân biệt 4 chế độ, tìm UID, lọc ứng viên, triage thủ công `Unclassified`, reload bền vững, STOP và xuất JSON xác minh SHA-256 (đã gia cố V9 giữ nút STOP khi lỗi `/report`, siết điều kiện bước `healthy`/`candidates > 0` và phân trang đủ 50 bản ghi qua [monitor-controls-smoke.mjs](../frontend/scripts/monitor-controls-smoke.mjs)). | — |
| **G6** | Đánh giá thực nghiệm lab độc lập | `PENDING_STUDENT_EVIDENCE` | [Hai phiên kỹ thuật VMware V8](../reports/vmware_v8_readiness.json), hai model ghim, journal đã kiểm tra, phiếu mù còn null. Công cụ hậu kiểm đã chạy với fixture. | Người có thẩm quyền thực hiện các phiên acceptance, hai người khóa nhãn độc lập và đối chiếu mốc sự kiện. |
| **G7** | Nghiệm thu hệ thống, kiểm thử, tài liệu và demo | `PARTIAL` | Windows sau V7 và V8 cùng đạt 2.287 passed, 16 skipped. Build 11/11, Chrome live START/reload/STOP/export ở cả v1 và v2. CI backend và frontend đạt trên `7c9e9fa`. [Hồ sơ học thuật V8](DA005_RESEARCH_REPORT_V8.md). | Bổ sung kết quả G6, xác nhận nhóm và GVHD, hoàn tất hồ sơ nộp. Chi tiết CI theo SHA trong [handoff](CODEX_HANDOFF.md). |

---

## 2. Kết quả Benchmark Ngoại tuyến & Kiểm chứng Live Bình thường

**Đối chiếu V9-3 (30/11/2026).** G2 `PARTIAL`: chấm lại 23.145 flow IoT-23 34-1 bằng từng artifact đóng băng tái lập bốn nhóm nhãn của cả v1 và v2. G5 `PASS`: fixture 55 dòng chứng minh phạm vi lọc của trang, export toàn phiên, telemetry trang cuối và từ chối bản xuất lệch số triage. G7 `PARTIAL`: 35 kiểm thử Python có trọng tâm, TypeScript, lint, build 11/11, Chrome fixture, replay tổng hợp và phiên VMware lành tính đã kiểm tra. Phiên mới có hai ứng viên trên hai flow; chưa có nhãn độc lập. G6 `PENDING_STUDENT_EVIDENCE`. [Số đếm, phép đo và hash](../reports/vmware_v93_verification.json) · [Hình và diễn giải dùng cho báo cáo](DA005_RESEARCH_REPORT_V8.md).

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

### 2.3. Kiểm chứng trực tiếp Artifact v2 đóng băng ở ngưỡng `0,15` (V7)

Bằng chứng định lượng trong [zeek_v2_frozen_artifact_eval_20261129.json](../reports/zeek_v2_frozen_artifact_eval_20261129.json) đánh giá **trực tiếp** artifact JSON đã export `zeek-causal-v2-domain-adapted.json` (`sha256=05cde0495e589d77f1efc9105a76497b9d31784c54068979f445440213803731`, ngưỡng `0,15`) so với v1 fallback (`6b301da0...`, ngưỡng `0,40`), tách biệt hoàn toàn với cấu hình nghiên cứu V5 ở ngưỡng `0,25`:

- **Tính tái lập & tương đương online**: `reproducible_exact_sha256_match = true`, `offline_online_parity_max_abs_diff = 0,0` trên `14` flow live V6 trong SQLite journal.
- **Tập lành tính VMware (`attack_recall_status = PENDING_STUDENT_EVIDENCE`)**:
  - `vmware_in_calibration_benign` (`29` flow): v1 `19/29` (`FPR 0,6552`, trung vị `0,540568`) -> v2 `0/29` (`FPR 0,0000`, trung vị `0,000898`, max `0,071336`).
  - `vmware_strictly_heldout_benign` (`16` flow giữ kín): v1 `6/16` (`FPR 0,3750`, trung vị `0,338172`) -> v2 `0/16` (`FPR 0,0000`, trung vị `0,000766`, max `0,07628`).
  - `vmware_live_v6_benign_sessions` (`14` flow live V6): v1 `14/14` (`FPR 1,0000`, trung vị `0,754416`) -> v2 `0/14` (`FPR 0,0000`, trung vị `0,005551`, max `0,011543`).
- **Tập công khai IoT-23 ở ngưỡng `0,15`**:
  - `iot23_validation` (`3.661`): `TP=7, FP=4, FN=9`, `Precision=0,6364`, `Recall=0,4375`, `F1=0,5185`, `FPR=0,0011`, `PR-AUC=0,5748`, `ROC-AUC=0,9407` (v1: `F1=0,1793`, `FPR=0,0318`).
  - `exploratory_previously_inspected_test` (`4.660`): `TP=11, FP=70, FN=3`, `Precision=0,1358`, `Recall=0,7857`, `F1=0,2316`, `FPR=0,0151`, `PR-AUC=0,1976`, `ROC-AUC=0,9827` (v1: `F1=0,0756`, `FPR=0,0573`).
  - `unseen_benign_somfy_7_1` (`130`): v1 `9/130` (`FPR 0,0692`) -> v2 `1/130` (`FPR 0,0077`).
  - `external_8_1` (`10.403`, lưu ý kỹ thuật): ở ngưỡng `0,15`, v2 đạt `TP=8.222, FP=2.067, FN=0`, `Precision=0,7991`, `Recall=1,0000`, `F1=0,8883`, `FPR=0,9477`, `PR-AUC=0,9995`, `ROC-AUC=0,9979` do ngưỡng thấp gây lan truyền cửa sổ nhân quả theo IP nguồn khi host bị bão hòa bởi lưu lượng C&C (v1 đạt `TP=8.222, FP=2, F1=0,9999`). Đây là lý do quan trọng giữ `v2` ở trạng thái `experimental` và chưa nâng mặc định trước khi có bằng chứng lab G6.

---

## 3. Đối chiếu Tiêu chí Hoàn thành (Definition of Done)

**Bàn giao V10, 30/11/2026.** Đã kiểm tra lại export của phiên V9-3 đã dừng, chạy fallback replay và đối chiếu các bảng chính trong Word với JSON tại SHA sản phẩm `394a283`. Đã kiểm tra cài đặt demo trên bản source sạch và bàn giao [hướng dẫn cùng danh mục thành phần](../readme.txt). Hai hồ sơ calibration khớp dữ liệu đã niêm phong, các phiếu A/B còn trống. Nhóm xác nhận chưa có hồ sơ G6 mới. G6 giữ `PENDING_STUDENT_EVIDENCE`, G7 giữ `PARTIAL` tới khi đủ điều kiện nghiệm thu cuối.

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
- [x] Đầy đủ launcher tiền kiểm, full Python regression (`2.287 passed, 16 skipped`), frontend build và CI.
- [x] Tài liệu kiến trúc, runbook demo và hướng dẫn thực nghiệm lab; **đã có hồ sơ học thuật V8, chờ kết quả và xác nhận G6**.

---

## 4. Giới hạn bắt buộc công bố khi báo cáo

1. **Chưa chứng minh được Attack Recall trong VMware lab thực tế**: Tỷ lệ cảnh báo nhầm `0/5` (live) và `0/16` (held-out) chứng minh hiệu quả thích nghi miền trên nền lưu lượng bình thường, nhưng **không thay thế** cho đánh giá phát hiện tấn công thật tại cổng G6.
2. **Đánh đổi của `ignore_checksums = T`**: Thiết lập này bắt buộc để khắc phục lỗi `bad_resp_checksum` của virtual NIC VMware, đồng nghĩa Zeek không còn loại bỏ gói tin hỏng checksum lớp vận chuyển trên card mạng ảo này; do đó hệ thống chỉ được phép chạy trong mạng Host-only cô lập.
3. **Độ trễ phát hiện phụ thuộc Zeek**: Tốc độ suy luận AI dưới `0,2 ms`, nhưng tổng độ trễ từ lúc mở kết nối tới khi có cảnh báo (`~1,7–5,6 s`) phụ thuộc chủ yếu vào thời điểm đóng kết nối để Zeek ghi dòng `conn.log` và chu kỳ poll `1 s`.

## V11-1 · G1 dữ liệu ngoại tuyến

PASS tiêu chí quy mô và kiểm kê với 189.036 TRAIN sạch, 37.041 VALIDATION và 35.727 TEST. Capture và địa chỉ thiết bị chủ thể được tách theo split. Độc lập phần cứng chưa xác minh. Phạm vi G6 vẫn chờ chứng cứ của sinh viên. [Số liệu và giới hạn](DA005_V11_RESEARCH.md)

**V11-2 · G2 offline PASS về quy trình benchmark.** Ba họ thuật toán, hai schema, ba kiến trúc đã được so sánh trên VALIDATION. Sau khi khóa, TEST có 35.727 flow. Macro F1 đa lớp HGB 0,1692 và coverage 46,71%. Chất lượng nhận dạng nhóm thấp, nhất là C&C và Other Attack. [Kết quả chi tiết](DA005_V11_RESEARCH.md)

**V11-3 · Tích hợp opt-in đa lớp & đối chứng live benign (30/11/2026).** Pipeline `v11_inference.py` (`DA005_ALLOW_EXPERIMENTAL_V11_MODEL=1`, ghim `LOCK_SHA256` + `ALLOWED_TYPES` skops) được xác minh trên phiên lành tính VMnet2 (`session_status=stopped`): `1` flow, điểm `0,8417`, `predicted_category = Other Attack`, parity offline-online `0,0`, trung vị suy luận `40,1175 ms` ([v11_benign_monitor.json](../reports/v11_benign_monitor.json)). Ứng viên này là lệch miền trên lưu lượng lành tính chưa gắn nhãn độc lập, không phải TP tấn công; bản demo ổn định giữ V10 (`v1` mặc định, `v2` opt-in) và G6 giữ `PENDING_STUDENT_EVIDENCE`.

**V11-4 · Mô phỏng ngoại tuyến có điều phối policy (`ucb1`/`random`).** Xác minh [fixture_service.py](../src/red_team_ai/fixture_service.py) + [simulate_zeek_v11.py](../scripts/simulate_zeek_v11.py) (`12` flow mỗi chính sách, `network_flows_observed = 0`, `ground_truth_status = fixture_only`, `max_batch_online_difference = 0,0`, zero leakage vào `conn.log`) trong [v11_fixture_simulation.json](../reports/v11_fixture_simulation.json). HGB gọi sai `10/12` (`ucb1`) và `11/12` (`random`) giao dịch HTTP/DNS mô phỏng thành `DoS/DDoS`.

**V11-6 · Mở rộng corpus 22 capture & đánh giá cải thiện đa lớp (`experimental_research_only`).** Corpus `DA005-IoT23-V11.6` (`395.773` flow trên `14` host tách biệt, đầy đủ 5 lớp trên cả `TRAIN` và `VALIDATION`, `42.803` flow giữ ngoài `TRAIN`/`VALIDATION` V11-6 gồm `39-1` và `49-1` chưa từng dùng trước V11-6, còn `honeypot-5-1` và `44-1` từng xuất hiện trong lịch sử V3) cải thiện rõ trên IoT-23 (`V11-6 Two-Stage HGB` hạ `benign FPR` từ `41,74%` xuống `14,04%`, nâng `C&C Recall` từ `10,0% -> 67,5%`, `V11-6 Binary` đạt `Macro F1 = 0,9604`; `DoS/DDoS` chỉ có `1` mẫu trên TEST). Tuy vậy mô hình chưa cân chỉnh nền đích vẫn bị domain shift trên VMware (`8/16` FP trên `benign-heldout-03` vs `0/16` ở `Frozen v2`), nên không nâng mặc định và giữ nguyên V10/G6 `PENDING_STUDENT_EVIDENCE` ([Báo cáo V11-6](DA005_V11_6_MODEL_IMPROVEMENT.md)).

**V11-7 · Thích ứng miền VMware, kiểm soát khóa trước TEST & mô phỏng hỗn hợp (`edb1c6de` + V11-7c).** PASS cho hạng mục nghiên cứu opt-in ngoại tuyến (chưa cấp chứng cứ `G6` live). Bổ sung `29` flow vô hại VMware vào `TRAIN`, khóa 48 tổ hợp trước `evaluate` ([v11_7_selection_lock.json](../reports/v11_7_selection_lock.json), `SHA-256 = 16dd9c3b...`), đưa FP trên 3 tập vô hại VMware ngoài `TRAIN` xuống `0/28` (`0/16`, `0/1`, `0/11`) cho cả `v11_7_binary`, `v11_7_direct` (winner VAL) và `v11_7_two_stage` (`flow_behavioral_v4`); đạt `Weighted F1 = 0,9923` (`direct`) / `0,9979` (`two_stage`) trên TEST-all và `0,9991` / `0,9992` trên `39-1+49-1`, `max_batch_online_difference = 0,0` trong mô phỏng hỗn hợp ([v11_7_mixed_fixture_simulation.json](../reports/v11_7_mixed_fixture_simulation.json)), đồng thời ghi nhận rõ `DoS/DDoS F1 = 0,0` trên capture `17-1` VALIDATION và giới hạn trên giao dịch tổng hợp `FixtureService`. `G6` giữ `PENDING_STUDENT_EVIDENCE` ([Báo cáo V11-7](DA005_V11_7_DOMAIN_ADAPTATION.md)).

**V11-8 · Tích hợp runtime V11-7, Chrome E2E live VMware benign, đánh giá hỗn hợp 4 luồng & phân tích DoS (`7a04d6df`, `8bac5b32`).** PASS cho kiểm chứng tích hợp toàn hệ thống opt-in ngoại tuyến + live VMware benign (chưa cấp chứng cứ `G6` live attack). Xác minh FastAPI runtime trên `.skops` thật ([v11_8_runtime_integration.json](../reports/v11_8_runtime_integration.json)); chạy Chrome E2E live VMware trên cảm biến `Zeek 8.0.11` tách biệt kho V10 cho `v11_7_direct` (`2/2 Normal`, `0` FP, `17,0155 ms`) và `v11_7_two_stage` (`2/2 Normal`, `0` FP, `29,6495 ms`, [v11_8_live_benign_vmware.json](../reports/v11_8_live_benign_vmware.json)) rồi khôi phục V10 ổn định; giải thích gốc rễ `FixtureService tcp/80` (`0` HTTP trong calibration vs `14.402` DoS port `80` trong `TRAIN`) và gốc rễ `DoS 17-1` (`7.040/7.040` phát hiện nhị phân, lệch cấu trúc single-flow giống `Port Scan`, [v11_8_dos_root_cause_analysis.json](../reports/v11_8_dos_root_cause_analysis.json)), cùng 4 luồng hỗn hợp ([v11_8_mixed_traffic_evaluation.json](../reports/v11_8_mixed_traffic_evaluation.json)). `G6` giữ nguyên `PENDING_STUDENT_EVIDENCE` ([Báo cáo V11-8](DA005_V11_8_FINAL_INTEGRATION.md)).

**V12 · Sản phẩm web thống nhất Dual-AI, Chrome E2E 7 tuyến & hồ sơ bàn giao GVHD (30/11/2026).** PASS cho tích hợp web đánh giá hỗn hợp AI đa lớp trên `/automated-lab` qua `/api/v1/mixed-ai-sessions` (song song và giữ nguyên `V10 Synthetic Replay` làm fallback khi thiếu artifact riêng) ([v12_web_mixed_demo_verification.json](../reports/v12_web_mixed_demo_verification.json)): 7/7 route Next.js đạt HTTP `200` với `0` lỗi trang; `v11_7_direct` + `ucb1` (`18` flow, `0/16` benign FP, `2/2` attack TP, `reviewed_total = 1`, trung vị `7,7725 ms`, `delta = 0,0`) và `v11_7_two_stage` + `random` (`12` flow, `0/10` benign FP, `2/2` attack TP, trung vị `9,2576 ms`, `delta = 0,0`) đều vượt kiểm chứng `Journal PASS` kèm hai ảnh giao diện đã lọc ([v12-mixed-ai-demo.png](figures/v12-mixed-ai-demo.png), [v12-vmware-session.png](figures/v12-vmware-session.png)) và dàn ý slide/poster ([DA005_SLIDE_AND_POSTER_OUTLINE_V12.md](DA005_SLIDE_AND_POSTER_OUTLINE_V12.md)). Trạng thái cổng chính thức giữ nguyên: **`G0`, `G1`, `G2`, `G7`: `PARTIAL`**; **`G3`, `G4`, `G5`: `PASS`**; **`G6`: `PENDING_STUDENT_EVIDENCE`**.

## Đối chiếu hồ sơ cuối kỳ ngày 03/12/2026

Hai journal hiệu chuẩn đã STOP và có seal (5 + 4 flow). Một sự kiện chưa ghép UID trong phiên năm flow. Hai sự kiện của phiên bốn flow liên kết được UID. Bốn phiếu gốc còn null. Bản A có hỗ trợ AI chỉ ghi hai nhãn 0, bản B còn 9 null. Phiên kỹ thuật v1 cuối kỳ có một ứng viên chưa phân xử. G6 duy trì `PENDING_STUDENT_EVIDENCE`. G3–G5 đạt, G0/G1/G2/G7 hoàn thành một phần. [Chứng cứ tổng hợp](../reports/final_submission_verification.json)
