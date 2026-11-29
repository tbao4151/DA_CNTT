# DA005 · Hướng dẫn Thực nghiệm Phòng Lab & Nghiệm thu (Dành cho Sinh viên & Giảng viên Hướng dẫn)

Tài liệu chuẩn hóa quy trình chuẩn bị, vận hành, thu thập chứng cứ, gán nhãn mù độc lập và đánh giá sau phiên cho đề tài **DA005 — SENTINEL LAB (Mini-SIEM & SOC ứng dụng AI)** theo [Kế hoạch tổng thể v1.1](DA005_MASTER_PLAN.md).

---

## 1. Điều kiện chuẩn bị trước khi thực nghiệm

1. **Cô lập mạng VMware Host-only**:
   - Đảm bảo card mạng ảo Host-only (`VMnet2`) chỉ kết nối hai máy thực nghiệm nội bộ theo đúng CIDR đã phê duyệt trong hồ sơ riêng (`<PRIVATE_DIR>/profile.json`), không bật NAT/Bridged, không bật IP Forwarding trên card Host-only và không định tuyến ra mạng ngoài lab.
   - Kiểm tra đồng bộ đồng hồ UTC giữa máy chủ Windows và Ubuntu guest (`skew_ms <= 2000 ms`).
2. **Cảm biến Zeek & quyền tối thiểu trên Ubuntu guest**:
   - Đảm bảo `zeekctl status` ở trạng thái `running`.
   - Cấu hình `/opt/zeek/share/zeek/site/local.zeek` đã bật `redef ignore_checksums = T;` (tránh tạo tác virtual-NIC TX checksum offload khiến Zeek ghi sai `conn_state = OTH` và `resp_pkts = 0`).
   - Thư mục `/opt/zeek/logs` giữ nguyên quyền `2770 root:zeek`; người dùng SSH chỉ đọc tăng dần `/opt/zeek/logs/current/conn.log` thông qua helper không tham số `/usr/local/sbin/da005-read-zeek-conn` được cấp phép trong `/etc/sudoers.d/da005-zeek-read`. Không cấp quyền sudo rộng hoặc thêm user SSH vào nhóm `zeek`.
3. **Môi trường phần mềm & Build sẵn sàng**:
   - Python `.venv` đã cài phụ thuộc và `frontend/` đã build (`npm.cmd run build`).
   - Chuẩn bị sẵn thư mục lưu trữ phiên riêng nằm hoàn toàn **ngoài Git** (`<PRIVATE_SESSIONS_DIR>`) và ghi nhận trước SHA-256 của `profile.json`, `manifest.json` và model JSON.

## 2. Kiến trúc thực nghiệm và nguyên tắc tách biệt Ground Truth

```mermaid
flowchart TD
  H[Hoat dong mang binh thuong trong lab] --> NET[Mang co lap VMware Host-only]
  OP[Thuc nghiem an ninh co phep do nguoi van hanh kiem soat] --> NET
  NET --> ZEEK[Zeek Sensor / conn.log]
  ZEEK --> READ[Helper quyen toi thieu doc tang dan]
  READ --> BLUE[Continuous Journal + AI Inference khong nhan]
  BLUE --> SOC[Next.js SOC Dashboard / Triage Unclassified]
  OP -. Chi ghi moc thoi gian & kich ban .-> PROTO[session_protocol.json ngoai he thong]
  BLUE --> BLIND[Xuat mau mu khong diem AI]
  BLIND --> A1[Nguoi gan nhan A]
  BLIND --> A2[Nguoi gan nhan B]
  A1 --> ADJ[Hoa giai bat dong -> final_labels.json]
  A2 --> ADJ
  PROTO --> EVAL[Cong cu danh gia sau phien G6]
  BLUE --> EVAL
  ADJ --> EVAL
```

**Nguyên tắc bất biến**:
- Tuyệt đối **không** truyền nhãn kịch bản, `session_protocol.json`, hay kết quả điều phối vào Blue Team detector.
- Cảnh báo tự động từ AI là **nghi vấn để SOC xem xét** (`Unclassified`), **không** phải sự cố đã xác nhận.

## 3. Cách khởi động hệ thống và kiểm tra cảm biến

1. **Kiểm tra điều kiện cổng loopback (không khởi chạy nền)**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 `
     -ProfilePath <PRIVATE_PROFILE_JSON> -ProfileSha256 <64_HEX_SHA256> `
     -SessionsDir <PRIVATE_SESSIONS_DIR> `
     -ManifestPath <PRIVATE_MANIFEST_JSON> -ManifestSha256 <64_HEX_MANIFEST_SHA256> `
     -PublicCorpusManifest -ConfirmHostOnly -CheckOnly
   ```
2. **Khởi động Backend (Loopback `127.0.0.1:8000`) và Frontend (`127.0.0.1:3000`)**:
   - Bỏ cờ `-CheckOnly` ở lệnh trên hoặc chạy riêng từng terminal (`start_vmware_demo.py` và `npm.cmd run start` trong `frontend/`).
   - Lưu ý: Mặc định hệ thống chạy JSON model **v1** (`model_origin = public_corpus_research_domain_shift` hoặc `pinned_lab_manifest`). Mô hình 13 đặc trưng cửa sổ thời gian **v2** giữ trạng thái **experimental** và chỉ nạp khi đặt biến môi trường `DA005_ALLOW_EXPERIMENTAL_V2_MODEL=1` với artifact v2 tương ứng.
3. **Truy cập giao diện SOC**:
   - Mở `http://127.0.0.1:3000/vmware-session`.
   - Kiểm tra hiển thị đúng badge `LIVE CONTINUOUS · ZEEK CONN.LOG`, nguồn `guest_zeek_incremental`, trạng thái mô hình và không có số `0` giả trước khi chạy.

## 4. Phương pháp thu thập chứng cứ thực nghiệm (Đối chứng & An ninh có phép)

Mỗi thực nghiệm phải thực hiện theo phiên độc lập:

1. **Khởi tạo hồ sơ phiên ngoại tuyến (tách khỏi detector)**:
   ```powershell
   .\.venv\Scripts\python.exe scripts/g6_experiment_toolkit.py init-session `
     --session-dir <PRIVATE_G6_DIR>\session-01 `
     --session-id g6-session-01 `
     --experiment-type benign_control `
     --operator-id student_a `
     --authorized-cidr <LAB_CIDR> `
     --host-utc <ISO_UTC_HOST> --guest-utc <ISO_UTC_GUEST>
   ```
   *(Với phiên có sự kiện an ninh được giảng viên/nhóm phê duyệt, dùng `--experiment-type authorized_security_experiment` và truyền `--events-json` ghi rõ `started_at_utc` / `ended_at_utc` từ đồng hồ độc lập bên ngoài detector).*
2. **Vận hành giám sát trực tiếp**:
   - Nhấn **Bắt đầu giám sát (START)** trên `/vmware-session`, chờ giai đoạn chuyển sang `monitoring`.
   - Thực hiện tuần tự các phiên đối chứng bình thường (ví dụ thu qua `scripts/collect_hostonly_benign_baseline.py` hoặc thao tác SSH/HTTP/DNS thông thường trong lab) và các hoạt động thực nghiệm được cấp phép dưới sự kiểm soát trực tiếp của người vận hành. Không chạy malware hay khai thác tự động.
   - Quan sát cảnh báo xuất hiện trực tiếp cùng UID, `correlation_group`, `inference_duration_ms`, `observed_to_issued_ms` và `event_start_to_observed_ms`. Người vận hành có thể xác nhận review thủ công (`Unclassified`) nhưng **không** gán nhãn đúng/sai trên giao diện như ground truth cuối.
   - Nhấn **Dừng phiên (STOP)** để đóng sổ `records.sqlite3` an toàn và kiểm tra SHA-256 trên báo cáo.

## 5. Phương pháp xác minh Ground Truth độc lập bởi 2 người

1. **Xuất bộ mẫu mù (Blinded Export — loại bỏ toàn bộ điểm AI)**:
   ```powershell
   .\.venv\Scripts\python.exe scripts/g6_experiment_toolkit.py export-blinded `
     --journal <PRIVATE_SESSIONS_DIR>\continuous\<SESSION_ID>\records.sqlite3 `
     --out-dir <PRIVATE_G6_DIR>\session-01\blinded
   ```
   Lệnh này kiểm tra toàn vẹn từng bản ghi trong SQLite, dựng lại `conn.log` thuần mạng và tạo `annotator_a.json`, `annotator_b.json` với giá trị `null` (không chứa bất kỳ `score`, `candidate`, hay `Unclassified` nào).
2. **Hai thành viên gắn nhãn độc lập**:
   - Người A điền `0` (Normal) hoặc `1` (Attack) vào `annotator_a.json` dựa trên `conn.log` và nhật ký sự kiện độc lập của phiên.
   - Người B thực hiện độc lập trên `annotator_b.json` (không trao đổi trước khi khóa SHA-256).
3. **Kiểm tra đồng thuận & hòa giải bất đồng**:
   - Chạy `scripts/review_zeek_annotation_agreement.py` để thống kê tỷ lệ đồng thuận và số lượng bất đồng.
   - Nếu có bất đồng, tạo worksheet bằng `scripts/prepare_zeek_disagreements.py`, cùng xem xét chứng cứ gốc và khóa nhãn cuối qua `scripts/finalize_zeek_adjudication.py --confirm-manual-evidence-review` để sinh `final_labels.json`.

## 6. Cách đánh giá kết quả AI sau phiên

Sau khi có `final_labels.json` và `session_protocol.json` (cùng SHA-256 tương ứng):

```powershell
.\.venv\Scripts\python.exe scripts/g6_experiment_toolkit.py evaluate-session `
  --journal <PRIVATE_SESSIONS_DIR>\continuous\<SESSION_ID>\records.sqlite3 `
  --final-labels <PRIVATE_G6_DIR>\session-01\blinded\final_labels.json `
  --expected-labels-sha256 <LABELS_SHA256> `
  --protocol <PRIVATE_G6_DIR>\session-01\session_protocol.json `
  --expected-protocol-sha256 <PROTOCOL_SHA256> `
  --output-report reports/g6_session_eval_summary.json
```

Báo cáo tách bạch rõ ràng:
- **Chỉ số phân loại (kèm Wilson 95% CI)**: Confusion Matrix (`tp`, `fp`, `tn`, `fn`, `support`), `Precision`, `Recall`, `F1`, `FPR`, `PR-AUC (Average Precision)`, `ROC-AUC`.
- **Chỉ số độ trễ tách rời**:
  - `pure_inference_ms`: thời gian suy luận ML thuần túy trong bộ nhớ.
  - `sensor_observed_to_alert_ms`: thời gian từ lúc helper đọc được dòng log mới tới khi lưu xong cảnh báo vào SQLite.
  - `independent_detection_latency_ms`: **chỉ được tính khi có mốc `started_at_utc` độc lập từ `session_protocol.json`** (`issued_ns - event_started_ns`). Nếu không có đồng hồ sự kiện độc lập, hệ thống ghi rõ `NOT_MEASURED_NO_INDEPENDENT_EVENT_CLOCK`.

## 7. Tiêu chí nghiệm thu (Master Plan v1.1 G0–G7)

1. **G0 (Phạm vi & tài liệu nền)**: Hoàn thiện thuyết minh SIEM/SOC, Master Plan v1.1 và ký xác nhận nhóm + GVHD.
2. **G1 (Dữ liệu & Schema)**: Provenance rõ ràng, kiểm tra trùng/lỗi, chia `TRAIN`/`VALIDATION`/`TEST` độc lập theo host/capture, không rò rỉ nhãn.
3. **G2 (Tối ưu AI)**: Báo cáo so sánh baseline LR, causal-window 13 feature, domain-adapted LR, RF, Isolation Forest và rule không AI kèm phân tích lỗi & domain shift.
4. **G3 (Live Ingestion)**: Tự động đọc tăng dần Zeek `conn.log` qua helper quyền tối thiểu, chịu được rotation/restart/dedup.
5. **G4 (Live Inference & Alert)**: Suy luận tự động không nhận nhãn đầu vào, phát cảnh báo kèm chuỗi chứng cứ SHA-256.
6. **G5 (SOC Workflow)**: Giao diện `/vmware-session` START/STOP, reload bền vững, tìm UID, triage thủ công `Unclassified`, báo cáo kiểm chứng toàn vẹn.
7. **G6 (Đánh giá Lab độc lập)**: Thực hiện đủ phiên bình thường + phiên tấn công được cấp phép + gán nhãn 2 người độc lập + đo Precision/Recall/F1/FPR/PR-AUC và detection latency thực.
8. **G7 (Nghiệm thu tổng thể)**: Full regression, Next.js build, CI xanh, E2E trên trình duyệt, runbook và báo cáo học thuật hoàn chỉnh.

## 8. Các giới hạn hiện tại cần lưu ý khi bảo vệ

- **Domain shift công khai sang VMware Host-only**: Nếu thiếu hiệu chỉnh `redef ignore_checksums = T;` trên Zeek hoặc dùng nguyên baseline LR 9 đặc trưng công khai (`6/16` FP ngay cả sau sửa checksum), cảnh báo giả tăng rất cao. Mô hình thích nghi 13 đặc trưng giảm cảnh báo giả sạch giữ kín xuống `0/16`, nhưng **chưa chứng minh được Attack Recall trên lab VMware** khi chưa có dữ liệu G6 từ nhóm thực nghiệm.
- **Độ trễ phát hiện phụ thuộc vòng đời ghi log của Zeek**: Suy luận ML thuần chỉ mất dưới `0,1 ms` và xử lý từ lúc đọc log đến lưu cảnh báo chỉ khoảng `~30 ms`, nhưng Zeek `conn.log` thường chỉ ghi bản ghi sau khi kết nối kết thúc (hoặc hết timeout), nên độ trễ từ lúc kết nối mở đến lúc phát cảnh báo thực tế đo ở ngưỡng giây (`~1,7–5,6 s` trên probe SSH đóng kết nối).
- **Trạng thái G6**: Toàn bộ hạ tầng, giao thức và công cụ đánh giá mù đã sẵn sàng; kết luận hiệu quả phát hiện tấn công trong phòng lab phụ thuộc vào việc sinh viên và GVHD tiến hành phiên thực nghiệm an ninh được cấp phép.
