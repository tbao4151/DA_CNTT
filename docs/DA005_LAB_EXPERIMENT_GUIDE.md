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

## 4. Thu thập, gắn nhãn và đánh giá sau phiên

Trước START, nhóm và GVHD xác định phạm vi, người vận hành, hai người gắn nhãn và tiêu chí giải quyết bất đồng. Khóa hồ sơ, ghi sự kiện độc lập trong phiên, niêm phong journal sau STOP rồi giao bản mù cho người gắn nhãn. Lưu riêng kết quả calibration và acceptance. UID có nhãn chưa xác định giữ trạng thái pending.

Dùng [phiếu thao tác và lệnh G6](DA005_G6_OPERATOR_WORKSHEET.md) từ tiền kiểm đến báo cáo. Chỉ model chạy lúc thu có latency live. Báo cáo ghép cặp kiểm chứng hai phiếu, worksheet, hash nguồn và tái hiện điểm model trước khi so sánh trên cùng log. Báo độ trễ theo từng TP và theo cảnh báo đầu tiên của sự kiện. Ghi số sự kiện chưa liên kết khi báo cáo mức bao phủ.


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
