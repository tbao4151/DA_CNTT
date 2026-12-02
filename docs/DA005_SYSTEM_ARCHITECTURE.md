# DA005 · Kiến trúc Hệ thống SENTINEL LAB (Mini-SIEM & SOC)

Tài liệu mô tả luồng dữ liệu, nguồn gốc mô hình, chất lượng cảm biến và cách đo độ trễ của nguyên mẫu **SENTINEL LAB** từ baseline V9-3/V10 đến bản tích hợp web V12 theo [Kế hoạch tổng thể v1.4](DA005_MASTER_PLAN.md).

---

## 1. Định vị và nguyên tắc kiến trúc

- **Định vị**: Nguyên mẫu Mini-SIEM ứng dụng Machine Learning tập trung vào nhật ký kết nối mạng (`conn.log` của Zeek), kết hợp giao diện SOC phục vụ quan sát, lọc, tương quan theo thời gian và triage thủ công (`Unclassified`). Không tuyên bố thay thế SIEM cấp doanh nghiệp hay SOC trực 24/7.
- **Tách biệt 4 chế độ vận hành**:
  1. **Dataset Mode (`/`)**: Khảo sát và đánh giá benchmark ngoại tuyến trên bộ dữ liệu chuẩn tách biệt UNSW-NB15 (`42` đặc trưng dạng bảng). Không dùng mô hình UNSW-NB15 để chấm `conn.log`.
  2. **Synthetic Replay (`/automated-lab`, `/red-team-lab`)**: Mô phỏng SSE trên dữ liệu mẫu đã ghim; phân hệ Red Team chỉ lập kế hoạch/chọn kịch bản ngoại tuyến (`EXECUTION OFF`), không tự động tấn công và không truyền nhãn sang Blue Team.
  3. **Snapshot Mode (trong `/vmware-session`)**: Thu thập `conn.log` theo lượt sau khoảng chờ `125 s` Zeek flush (chế độ đối chiếu batch / fallback).
  4. **Live Continuous Mode (trong `/vmware-session`)**: Đọc tăng dần trực tiếp `/opt/zeek/logs/current/conn.log` qua helper quyền tối thiểu, suy luận ML cục bộ và ghi cảnh báo liên kết chứng cứ vào SQLite ngay khi Zeek xuất bản dòng log mới.

---

## 2. Sơ đồ luồng dữ liệu đầu-cuối

```mermaid
flowchart LR
  subgraph LAB["Môi trường VMware Host-only cô lập"]
    WIN["Host Windows"] <-->|"Lưu lượng bình thường / thực nghiệm có phép"| UBU["Ubuntu 24.04 Guest (Zeek)"]
    UBU -->|"ignore_checksums = T"| ZLOG["/opt/zeek/logs/current/conn.log (root:zeek)"]
    ZLOG --> HELPER["/usr/local/sbin/da005-read-zeek-conn (no-arg sudo)"]
  end

  subgraph CORE["FastAPI Loopback + Blue Team AI"]
    HELPER -->|"SSH + Base64 TSV frame + offset cursor"| MON["vmware_monitor.py"]
    MON --> HEALTH["sensor_health.py + telemetry_quality.py"]
    MON --> JRN["continuous_zeek.py (SQLite Journal + WAL/ROLLBACK)"]
    JRN --> FEAT1["v1: 9 đặc trưng Zeek (features.py)"]
    JRN --> FEAT2["v2 Experimental: 13 đặc trưng Causal Window (temporal_window.py)"]
    FEAT1 --> SCORE1["model_artifact.py (JSON-only fallback)"]
    FEAT2 --> SCORE2["causal_model_artifact.py (opt-in JSON-only)"]
  end

  subgraph SOC["Next.js SOC Dashboard & Hậu kiểm G6"]
    JRN --> UI["/vmware-session (9-step flow, Sensor Health, UID filter, Unclassified triage)"]
    JRN -.->|"export-blinded (ẩn điểm AI)" .-> BLIND["annotator_a / annotator_b -> final_labels.json"]
    BLIND --> EVAL["g6_experiment_eval.py (Precision/Recall/F1/FPR/PR-AUC + Detection Latency)"]
  end
```

---

## 3. Thành phần mô-đun cốt lõi

| Tầng | Tệp nguồn | Trách nhiệm |
|---|---|---|
| Sensor Reader (Guest) | `scripts/guest/read_current_conn.py`, `scripts/guest/install_read_current_conn_helper.sh` | Đọc tăng dần file thường theo con trỏ byte/SHA-256 anchor, phát hiện truncation/rotation, từ chối tham số dòng lệnh (`exit 64`). |
| Sensor Health | `src/blue_team_ai/sensor_health.py`, `src/blue_team_ai/telemetry_quality.py` | Kiểm tra daemon Zeek, quyền reader, độ lệch đồng hồ UTC, `ignore_checksums`, tỷ lệ `bad_resp_checksum` và tỷ lệ thiếu đặc trưng; phân loại `healthy` / `degraded` / `unhealthy`. |
| Streaming Persistence | `src/blue_team_ai/continuous_zeek.py` | SQLite `Journal` giữ con trỏ nguyên tử, chống trùng UID, phát hiện `#close` và chuyển thế hệ file, băm SHA-256 từng bản ghi chứng cứ, lưu `window_state` v2. |
| Feature & Model Engine | `src/blue_team_ai/features.py`, `src/blue_team_ai/temporal_window.py`, `src/blue_team_ai/model_artifact.py`, `src/blue_team_ai/causal_model_artifact.py`, `src/blue_team_ai/trusted_model.py` | Nạp artifact JSON thuần (không pickle/joblib, không import `scikit-learn` lúc suy luận API), kiểm chứng SHA-256 pin và tách biệt schema v1 (mặc định) vs v2 (`experimental` opt-in). |
| Control API | `src/api/vmware_capture.py`, `src/api/vmware_monitor.py`, `src/api/vmware_research.py`, `src/api/vmware_sessions.py` | Kiểm tra cô lập Host-only, khởi chạy/tạm dừng/tiếp tục/dừng hợp tác `MonitorSessions`, cung cấp `/sensor-health` và kiểm chứng báo cáo phiên. |
| Đánh giá G6 & Mù 2 người | `src/blue_team_ai/g6_experiment_eval.py`, `scripts/g6_experiment_toolkit.py` | Quản lý `session_protocol.json`, xuất mẫu mù loại bỏ mọi trường AI, liên kết UID/correlation_group và tính Precision/Recall/F1/FPR/PR-AUC + detection latency tách bạch. |
| SOC Dashboard | `frontend/src/components/VMwareMonitor.tsx`, `frontend/src/app/vmware-session/page.tsx` | Bảng điều khiển quy trình 9 bước, sức khỏe cảm biến, lọc UID/ứng viên, cảnh báo domain shift, xác nhận thủ công `Unclassified` và xuất JSON. |

---

## 4. Nguồn gốc mô hình (Model Lineage) & Chuyển miền dữ liệu

1. **UNSW-NB15 (Benchmark tham chiếu 42 đặc trưng)**: Dùng riêng để đối chiếu phương pháp ML tabular (`Attack Precision 84,11%`, `Recall 98,09%`, `F1 90,57%`). Hoàn toàn tách khỏi pipeline Zeek.
2. **Zeek v1 Fallback (`feature_schema_version = 1`, `9` đặc trưng)**: Logistic Regression (`class_weight=balanced`), huấn luyện trên `4.663` flow CTU IoT-23 `TRAIN`, chọn ngưỡng `0,40` trên `3.661` flow `VALIDATION`. Trong thí nghiệm ngoại tuyến `TEST`, `F1 = 0,0756`; do phụ thuộc `src_port`/`dst_port` và chênh lệch phân phối kích thước gói, mô hình này báo sai cao trên lưu lượng bình thường VMware (`6/16` sau sửa checksum, `5/5` trên phiên kiểm chứng live V6). Được giữ làm **mặc định an toàn** cho tới khi có đủ bằng chứng G6.
3. **Zeek v2 Experimental Causal Window Domain-Adapted (`feature_schema_version = 2`, `13` đặc trưng)**:
   - Loại bỏ `src_port`, `dst_port` (còn 7 đặc trưng cơ bản không phụ thuộc port) và bổ sung 6 đặc trưng cửa sổ thời gian nhân quả 60 giây theo IP nguồn (`win_orig_flow_count_60s`, `win_orig_unique_dst_ip_60s`, `win_orig_unique_dst_port_60s`, `win_orig_zero_resp_ratio_60s`, `win_orig_tcp_zero_resp_ratio_60s`, `win_orig_mean_orig_bytes_60s`), chỉ lọc `[ts - 60s, ts]` nên miễn nhiễm rò rỉ tương lai ngay cả khi Zeek ghi dòng đóng kết nối trễ theo thứ tự đóng TCP.
   - Bổ sung tái trọng số nền sạch mục tiêu (`benign-cal-01`, `benign-cal-02`) kèm khóa `target_calibration_source_sha256` độc lập với `VALIDATION` (`selected_threshold = 0,15`).
   - Kết quả đo thực tế trên artifact đóng băng (`sha256=05cde049...`, `reproducible_exact_sha256_match = true`, báo cáo [zeek_v2_frozen_artifact_eval_20261129.json](../reports/zeek_v2_frozen_artifact_eval_20261129.json)): giảm cảnh báo giả trên tập giữ kín `benign-heldout-03` từ `6/16 -> 0/16` và trên toàn bộ `14` flow bình thường live Host-only V6 từ `14/14 -> 0/14` (`0/5` trên phiên đối chứng chính), đạt `max_abs_diff = 0,0` giữa batch offline và continuous online. Trên capture ngoại lai bão hòa C&C `external_8_1` (`10.403` flow), ngưỡng `0,15` làm lan truyền cảnh báo theo cửa sổ IP nguồn (`FPR = 0,9477`, dù `PR-AUC = 0,9995`), do đó mô hình hiện giữ trạng thái `experimental` (`DA005_ALLOW_EXPERIMENTAL_V2_MODEL=1` hoặc cờ `-AllowExperimentalV2Model`) cho đến khi có dữ liệu tấn công lab G6 xác minh `Attack Recall`.

---

## 5. Cấu trúc độ trễ và ranh giới an toàn

- **Tách bạch 3 tầng độ trễ** (không đánh đồng suy luận phần mềm với detection latency thực):
  1. `inference_duration_ms`: thời gian suy luận toán học thuần (~`0,08–0,19 ms/flow` trên CPU không cần GPU/SciPy).
  2. `observed_to_issued_ms` tính từ lúc reader nhận log đến `issued_ns` của cảnh báo được lưu trong journal. Mốc này được lấy ngay trước INSERT. Thời gian commit SQLite và hiển thị UI chưa được đo riêng.
  3. `independent_detection_latency_ms` tính từ mốc sự kiện độc lập đến `issued_ns` của TP liên kết. Với hồ sơ niêm phong V8, liên kết phải đơn nghĩa theo UID hoặc nhóm tương quan. Báo cáo thêm `event_to_first_linked_alert_ms` và số sự kiện có liên kết. Các phép đo SSH lành tính cũ chỉ mô tả đường xử lý của cảm biến.
- **Ranh giới an toàn**: Mọi thao tác đọc log dùng binary/script tối thiểu quyền; phạm vi IP luôn kiểm chứng RFC1918 `/24` trở xuống; không có đường truyền nhãn từ Red Team hay evaluator vào Blue Team detector.

Mỗi lần đọc báo cáo, SQLite trả tổng số flow, ứng viên và triage của phiên cùng tối đa 50 bản ghi khớp truy vấn. Nhật ký thô của các dòng trên trang là đầu vào tính chất lượng telemetry. Khi xuất JSON, giao diện ghép các trang theo ID tăng dần và tính lại latency từ toàn bộ bản ghi. Trường `summary_scope` mô tả phạm vi từng thống kê. `page_summary_range` xác định trang cuối theo khoảng ID mở bên trái, đóng bên phải và số dòng thực tế. Bộ lọc cụm trong trình duyệt chỉ áp dụng trên trang đang xem.

G6 V8 đọc journal bằng SQLite `mode=ro`. Sau STOP, `seal-session` kiểm tra metadata phiên, khung thời gian, CIDR và khóa hash theo thứ tự của các bản ghi. Bộ đánh giá đối chiếu nguồn của nhãn, hai phiếu gốc, worksheet và điểm live trước khi chấm v1/v2 trên cùng dữ liệu. Các phương án V8 chỉ chạy trong phép so sánh ngoại tuyến. [Quy trình và giới hạn đo](DA005_G6_OPERATOR_WORKSHEET.md)

## Định hướng V11 (thiết kế nghiên cứu, chưa triển khai)

Giữ nguyên pipeline và artifact V10. Corpus Zeek mới dự kiến hơn 100.000 flow TRAIN hợp lệ; UNSW-NB15 không đi vào pipeline Zeek. Nghiên cứu classifier đa lớp trực tiếp hoặc hai tầng trên feature contract có phiên bản. Model mới chỉ tích hợp opt-in sau benchmark, kiểm chứng pin và parity. SOC dự kiến hiển thị score, nhóm hành vi dự đoán, confidence đã kiểm chứng/Unknown, correlation và evidence; dự đoán không phải verdict.

Red Team dự kiến điều phối mô phỏng vô hại và lưu lượng ứng dụng bình thường trên dịch vụ giả lập chuyên dụng trong lab đã duyệt. Không triển khai thực thi tấn công tự động, khai thác hoặc lệnh tùy ý. Blue Team chỉ nhận log Zeek, không nhận nhãn/kịch bản. Offline fixture, live simulation và thực nghiệm an ninh do người có thẩm quyền kiểm soát là các nguồn chứng cứ khác nhau. Chưa có kết quả kiểm chứng V11; theo dõi [Master Plan](DA005_MASTER_PLAN.md) và [handoff](CODEX_HANDOFF.md).

## Pipeline corpus V11-1

Lệnh chuẩn bị V11 lấy từng đoạn đầu log CTU, kiểm schema và biến đổi bằng parser Zeek hiện có. Đầu ra ngoài Git gồm một conn.log và một bảng nhãn theo UID cho mỗi capture. Split, hash và tổng hợp nằm trong manifest. Nhánh dữ liệu này phục vụ huấn luyện ngoại tuyến. [Thiết kế và số liệu](DA005_V11_RESEARCH.md)

## Tích hợp thử nghiệm V11-3 đến V11-8 (opt-in)

- **Blue Team đa lớp (`v11_inference.py`, `behavioral_features.py`, `continuous_zeek.py`, `vmware_research.py`, `start_vmware_demo.py`, `launch_local_demo.ps1`)**: chỉ kích hoạt khi truyền đồng thời `--allow-experimental-v11-model` (`DA005_ALLOW_EXPERIMENTAL_V11_MODEL=1`) và `--public-corpus-manifest`, không tương thích chéo với `--allow-experimental-v2-model`. `registered_scorer` hỗ trợ cả khóa V11-2 (`LOCK_SHA256`) và khóa V11-7 (`V11_7_LOCK_SHA256 = 16dd9c3b...` qua `--v11-lock-sha256` / `--v11-arch direct|two_stage`), kiểm tra danh sách kiểu `skops` hợp lệ (`ALLOWED_TYPES`), chiếu lược đồ `flow_v1` (9 cột) hoặc `flow_behavioral_v4` (15 cột) trước khi nạp `direct.skops` hoặc `two_stage.skops`, và ghi đủ `architecture` + `feature_count` + `predicted_binary_class` + `predicted_category` + `conditional_category_score` + `unknown` vào journal SQLite để [VMwareMonitor.tsx](../frontend/src/components/VMwareMonitor.tsx) và [vmware-session/page.tsx](../frontend/src/app/vmware-session/page.tsx) hiển thị minh bạch cạnh nhãn triage thủ công `Unclassified`. V10 (`v1` 0,40 mặc định / `v2` 0,15 opt-in) không thay đổi.
- **Red Team điều phối & Đánh giá hỗn hợp 4 luồng ([fixture_service.py](../src/red_team_ai/fixture_service.py), [simulate_zeek_v11.py](../scripts/simulate_zeek_v11.py), [evaluate_mixed_traffic_v11_8.py](../scripts/evaluate_mixed_traffic_v11_8.py))**: tách biệt Luồng A (synthetic `FixtureService`), Luồng B (replay công khai ngoài `TRAIN` không rò nhãn), Luồng C (28 flow VMware vô hại chưa train + hỗn hợp offline gắn nhãn `not_live_attack_evidence`) và Luồng D (live benign VMware `v11_8_live_benign_vmware.json`). Mọi kiểm chứng runtime & Chrome E2E đạt `max_batch_online_difference = 0.0`, `journal_integrity = PASS`; xem chi tiết tại [Báo cáo V11-8](DA005_V11_8_FINAL_INTEGRATION.md).

## Tích hợp sản phẩm Web V12 (`/automated-lab` & `/api/v1/mixed-ai-sessions`)

- **Kiến trúc Dual-Mode trên `/automated-lab`**: Frontend giữ nguyên khối **V10 Synthetic Replay** (`live-sessions` + `stepwise` SSE) và đặt khối **Đánh giá Hỗn hợp AI Đa lớp (V12)** ([MixedTrafficLab.tsx](../frontend/src/components/MixedTrafficLab.tsx)) phía trên theo thanh chọn chế độ. Trên máy không có artifact V11-7 riêng, `/api/v1/mixed-ai-sessions/catalog` trả `available = false` và `POST /api/v1/mixed-ai-sessions` từ chối fail-closed với HTTP `503` trong khi V10 Synthetic Replay vẫn chạy bình thường.
- **Ranh giới Zero-Leakage ([mixed_ai_sessions.py](../src/api/mixed_ai_sessions.py))**: Người dùng chọn mô hình được phép (`v11_7_direct` 9 đặc trưng hoặc `v11_7_two_stage` 15 đặc trưng), chiến lược Red Team (`ucb1` hoặc `random`) và nguồn dữ liệu có provenance (`vmware_benign_plus_public_attack_v11_8`, `public_iot23_mixed_v11_8`, `vmware_benign_only_v11_8`). Mỗi vòng chỉ sinh dòng `conn.log` sạch vào thư mục tạm cô lập để `Reader` và SQLite `Journal` của Blue Team suy luận `.skops` khóa SHA-256; tầng SOC triage thủ công (`POST /{sid}/records/{record_id}/review`) chỉ ghi nhãn `Unclassified`, còn `GET /{sid}/report` phân tách `operational_summary` khỏi `post_hoc_evaluation` và kiểm chứng `journal_integrity` + `max_batch_online_difference = 0,0`.

Bản phân phối cuối kỳ lấy nguồn replay qua cấu hình máy chủ `DA005_PRIVATE_ROOT`. Có thể chỉ định riêng thư mục artifact và corpus. Khi thiếu đầu vào đã khóa, yêu cầu tạo phiên Mixed AI trả 503. Bản cài sạch vẫn có Synthetic Replay. [Hồ sơ cuối kỳ](DA005_FINAL_SUBMISSION.md)
