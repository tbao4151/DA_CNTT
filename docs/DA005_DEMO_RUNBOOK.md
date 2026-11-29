# DA005 · Hướng dẫn Vận hành Demo Hội đồng (One-Click Demo & G6 Runbook)

Tài liệu chuẩn hóa quy trình kiểm tra môi trường, khởi chạy thống nhất, trình diễn 9 bước trực tiếp trên VMware Host-only, dự phòng snapshot/offline minh bạch và quy trình hậu kiểm độc lập G6 cho đề tài **DA005 — SENTINEL LAB**.

---

## 1. Điều kiện tiên quyết trước buổi demo

1. **Hạ tầng VMware Host-only**:
   - Bật máy ảo Ubuntu 24.04 (`ens33` trên mạng Host-only cô lập theo hồ sơ riêng). Không nối Bridged/NAT và không bật IP Forwarding.
   - Đảm bảo `zeekctl status` trên Ubuntu đang `running` và `/opt/zeek/share/zeek/site/local.zeek` có `redef ignore_checksums = T;`.
   - Kiểm tra đồng bộ đồng hồ UTC giữa máy chủ Windows và Ubuntu guest (độ lệch `<= 2 s`).
2. **Hồ sơ và mô hình ngoài Git**:
   - Chuẩn bị sẵn đường dẫn và mã băm SHA-256 của `profile.json`, `manifest.json`, và file mô hình JSON (chọn v1 mặc định hoặc v2 domain-adapted cho trình diễn nghiên cứu experimental).
   - Xóa cờ dừng cũ nếu phiên trước để lại trong thư mục lock riêng (`STOP_NOW`), và tạo thư mục phiên tách riêng để giữ lịch sử trình diễn sạch sẽ.
3. **Kiểm tra build Frontend & Cổng Loopback**:
   - Trong `frontend/`, bảo đảm đã chạy `npm.cmd run build`.
   - Chạy kiểm tra tiền khởi động không bật tiến trình nền:
     ```powershell
     powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 `
       -ProfilePath <PRIVATE_PROFILE_JSON> -ProfileSha256 <PROFILE_SHA256> `
       -SessionsDir <PRIVATE_SESSIONS_DIR> `
       -ManifestPath <PRIVATE_MANIFEST_JSON> -ManifestSha256 <MANIFEST_SHA256> `
       -PublicCorpusManifest -ConfirmHostOnly -CheckOnly
     ```

---

## 2. Khởi chạy hệ thống

- **Chế độ mặc định an toàn (Model v1 Fallback)**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 `
    -ProfilePath <PRIVATE_PROFILE_JSON> -ProfileSha256 <PROFILE_SHA256> `
    -SessionsDir <PRIVATE_SESSIONS_DIR> `
    -ManifestPath <PRIVATE_MANIFEST_JSON> -ManifestSha256 <MANIFEST_SHA256> `
    -PublicCorpusManifest -ConfirmHostOnly
  ```
- **Chế độ thử nghiệm Causal Window v2 Experimental (khi cần trình diễn kết quả V5/V6 giảm cảnh báo giả)**:
  Khởi chạy một lệnh (mở Backend kèm `DA005_ALLOW_EXPERIMENTAL_V2_MODEL=1` và Frontend):
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 `
    -ProfilePath <PRIVATE_PROFILE_V2_JSON> -ProfileSha256 <V2_PROFILE_SHA256> `
    -SessionsDir <PRIVATE_SESSIONS_DIR> `
    -ManifestPath <PRIVATE_MANIFEST_JSON> -ManifestSha256 <MANIFEST_SHA256> `
    -PublicCorpusManifest -AllowExperimentalV2Model -ConfirmHostOnly
  ```
  Hoặc khởi chạy thủ công từng terminal khi cần theo dõi log riêng:
  Khởi động Backend ở Terminal 1:
  ```powershell
  .\.venv\Scripts\python.exe scripts/start_vmware_demo.py `
    --profile <PRIVATE_PROFILE_V2_JSON> --profile-sha256 <V2_PROFILE_SHA256> `
    --sessions <PRIVATE_SESSIONS_DIR> `
    --manifest <PRIVATE_MANIFEST_JSON> --manifest-sha256 <MANIFEST_SHA256> `
    --public-corpus-manifest --allow-experimental-v2-model --confirm-hostonly
  ```
  Khởi động Frontend ở Terminal 2:
  ```powershell
  Set-Location E:\DA_CNTT\frontend
  npm.cmd run start -- --hostname 127.0.0.1 --port 3000
  ```
- Truy cập bảng điều khiển tại `http://127.0.0.1:3000/vmware-session`.

---

## 3. Kịch bản trình diễn 9 bước trên `/vmware-session`

| Bước | Hành động của người trình bày | Quan sát xác minh trên giao diện |
|---|---|---|
| 1. Kiểm tra chế độ | Chỉ rõ thanh phân biệt 4 chế độ (`Dataset`, `Synthetic Replay`, `Snapshot`, `Live Continuous`). | Xác nhận Red Team chỉ lập kế hoạch (`EXECUTION OFF`), không truyền nhãn sang Blue AI. |
| 2. Sensor Health Check | Nhấn **Kiểm tra cảm biến** trong khung Giám sát liên tục. | Hiển thị `HEALTHY`, phiên bản `Zeek 8.0.11`, `Reader OK`, `Skew < 2s`, `ignore_checksums T`. |
| 3. Bắt đầu (START) | Nhấn **Bắt đầu giám sát**. | Trạng thái chuyển `Đang kiểm tra cấu hình` -> `Đang theo dõi conn.log`; bộ đếm bước 1–4 sáng xanh. |
| 4. Phát lưu lượng thực tế | Mở kết nối SSH/DNS/TCP bình thường hoặc chạy phiên kiểm soát hợp lệ trong lab Host-only (không tự khai thác). | Zeek ghi `conn.log` tự động sau khi kết nối hoàn tất. |
| 5. Blue AI suy luận | Đợi chu kỳ poll `~1–2 s` mà **không** tải file thủ công. | Hiển thị `Flow đã chấm > 0`, badge mô hình (`v1 Fallback` hoặc `v2 Experimental Causal Window`), điểm xác suất và thời gian suy luận (`< 0,2 ms`). |
| 6. Kiểm tra tương quan & độ trễ | Chỉ rõ `Trung vị suy luận AI` vs `Cảm biến tới cảnh báo` vs `Zeek/luồng` và `Causal Window v2` state (`Hosts`, `Buffered`). | Minh bạch sự khác biệt giữa tốc độ xử lý phần mềm (~30 ms) và chu kỳ đóng flow của Zeek. |
| 7. Lọc & SOC Triage | Lọc `Chỉ ứng viên` / tìm theo UID; nếu có ứng viên cần xem xét, nhấn **Ghi triage Unclassified**. | Xác nhận trạng thái chuyển `Đã ghi triage · Unclassified` (hệ thống không tự kết luận Attack thật). |
| 8. Reload kiểm tra bền vững | Tải lại (F5) trang trình duyệt. | Phiên, số liệu đã chấm, triage và lịch sử bản ghi được khôi phục nguyên vẹn từ SQLite. |
| 9. Dừng (STOP) & Xuất báo cáo | Nhấn **Dừng giám sát**, chờ `Đã dừng`, nhấn **Tải báo cáo giám sát**. | Tệp JSON chứa đầy đủ danh sách bản ghi đã xác minh SHA-256, sẵn sàng đưa vào hậu kiểm G6. |

---

## 4. Hậu kiểm độc lập G6 sau buổi thực nghiệm (Không có nhãn AI)

1. Khởi tạo hồ sơ phiên thực nghiệm trước khi bấm `START` bằng `g6_experiment_toolkit.py init-session` (có thể truyền `--events-json` chứa `started_at_utc`/`ended_at_utc` hoặc cập nhật `events_template.json` trong thư mục phiên).
2. Sau khi hoàn tất phiên thực nghiệm và bấm `STOP`, xuất mẫu mù cho 2 người đánh giá:
   ```powershell
   .\.venv\Scripts\python.exe scripts/g6_experiment_toolkit.py export-blinded `
     --journal <PRIVATE_SESSIONS_DIR>\continuous\<SESSION_ID>\records.sqlite3 `
     --out-dir <PRIVATE_G6_DIR>\blinded
   ```
3. Hai người điền `annotator_a.json` và `annotator_b.json` độc lập (không xem điểm dự đoán mô hình), chạy `review_zeek_annotation_agreement.py`, hòa giải bất đồng (`prepare_zeek_disagreements.py --acknowledge-private-uids` + `finalize_zeek_adjudication.py --confirm-manual-evidence-review`) và kiểm tra chuỗi hash (`verify_zeek_final_labels.py --log ... --annotation-a ... --annotation-b ... --worksheet ... --final-annotation ...` cùng các `--expected-*-sha256`).
4. Đối chiếu với `session_protocol.json` (đã ghi `started_at_utc`, `ended_at_utc` và `linked_uids` / `linked_correlation_groups`) bằng `g6_experiment_toolkit.py evaluate-session` để thu Confusion Matrix, Precision, Recall, F1, FPR, PR-AUC và `independent_detection_latency_ms`.

### 4.1. Checklist thao tác trên Laptop & VMware cho Sinh viên (G6)

1. **Cô lập VMware Host-only**: Bật VM Ubuntu (`ens33` trên `VMnet2`), kiểm tra không gắn Bridged/NAT và không bật IP forwarding; xác nhận lệch đồng hồ UTC giữa Windows host và Ubuntu guest `<= 2 s`.
2. **Kiểm tra Zeek & helper tối thiểu quyền**: Trên VM, kiểm tra `zeekctl status` ở trạng thái `running` và `/opt/zeek/share/zeek/site/local.zeek` giữ `redef ignore_checksums = T;`.
3. **Kiểm tra tiền khởi động & mở UI**: Chạy `launch_local_demo.ps1 ... -ConfirmHostOnly -CheckOnly` (trạng thái `PASS`), sau đó khởi chạy phiên demo (mặc định v1 hoặc thêm `-AllowExperimentalV2Model` cho phiên đối chứng v2) và mở `http://127.0.0.1:3000/vmware-session`.
4. **Xác nhận Sensor Health**: Chỉ tiếp tục khi giao diện báo `HEALTHY` (không có lỗi checksum hoặc mất kết nối reader).
5. **Chạy phiên đối chứng & tấn công được cấp phép**: Ghi lại mốc UTC thực tế vào sự kiện phiên (`init-session`), bấm **Start Live Continuous Monitoring**, thực thi tác vụ bình thường hoặc tấn công trong phạm vi VMnet2 cô lập, sau đó bấm **Stop**.
6. **Khóa chứng cứ & gắn nhãn mù 2 người**: Chạy `export-blinded` -> 2 sinh viên/GV độc lập điền `annotator_a.json` và `annotator_b.json` -> chạy `review_zeek_annotation_agreement.py` -> `prepare_zeek_disagreements.py --acknowledge-private-uids` -> `finalize_zeek_adjudication.py --confirm-manual-evidence-review` -> `verify_zeek_final_labels.py` -> `evaluate-session`.

---

## 5. Dự phòng và xử lý sự cố minh bạch

- **Nếu chế độ Continuous gặp gián đoạn kết nối SSH tạm thời**: Giao diện hiển thị `Đang nối lại SSH`; có thể dùng **Tiếp tục từ checkpoint** mà không trùng hoặc mất con trỏ SQLite.
- **Nếu cảm biến báo `DEGRADED` (`zeek_bad_responder_checksum_detected`)**: Kiểm tra lại `redef ignore_checksums = T;` trong `local.zeek` và deploy lại Zeek trước khi đánh giá mô hình.
- **Nếu Demo tại hội đồng không có mạng VMware tại chỗ**: Sử dụng đường dẫn `/new-log-review` hoặc `/automated-lab` kèm công bố rõ đây là dữ liệu lịch sử / `SYNTHETIC REPLAY` — tuyệt đối không gọi là phát hiện live.
