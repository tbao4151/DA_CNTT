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
   - Nếu có `STOP_NOW`, ghi nhận trạng thái và liên hệ người vận hành đã đặt cờ. Dùng thư mục phiên riêng cho từng lần demo.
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
- **Chế độ thử nghiệm V11-7 Multiclass Experimental Opt-In (dùng kho session riêng, không ghi đè V10)**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts/launch_local_demo.ps1 `
    -ProfilePath <PRIVATE_PROFILE_V11_7_JSON> -ProfileSha256 <V11_7_PROFILE_SHA256> `
    -SessionsDir <PRIVATE_V11_7_SESSIONS_DIR> `
    -ManifestPath <PRIVATE_V11_6_MANIFEST_JSON> -ManifestSha256 <V11_6_MANIFEST_SHA256> `
    -PublicCorpusManifest -AllowExperimentalV11Model `
    -V11LockSha256 16dd9c3ba27cbda47d4e5f29b66cd110e3a15a6b767d1317c7ffab920391b462 `
    -V11Arch direct -ConfirmHostOnly
  ```
  (Đổi `-V11Arch two_stage` kèm profile chứa `two_stage.skops` nếu muốn trình diễn mô hình nghiên cứu 15 đặc trưng; chi tiết xem [báo cáo V11-8](DA005_V11_8_FINAL_INTEGRATION.md).)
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
  Set-Location frontend
  npm.cmd run start -- --hostname 127.0.0.1 --port 3000
  ```
- Truy cập bảng điều khiển tại `http://127.0.0.1:3000/vmware-session`.

---

## 2B. Trình diễn Đánh giá Hỗn hợp AI Đa lớp V12 trên `/automated-lab`

1. Mở `http://127.0.0.1:3000/automated-lab`.
2. **Khi máy lab có sẵn artifact khóa `V11-7` (chế độ mặc định trên laptop demo)**:
   - Chọn mô hình AI (`v11_7_direct` 9 đặc trưng hoặc `v11_7_two_stage` 15 đặc trưng), chiến lược Red Team (`ucb1` hoặc `random`), nguồn dữ liệu có provenance (`VMware Benign + Public Attack`, `Public IoT-23 Mixed`, hoặc `VMware Benign Only`) và số vòng (`1–12`).
   - Nhấn **Bắt đầu đánh giá hỗn hợp AI**, theo dõi bảng kết quả SSE theo thời gian thực (`Normal` / `C&C` / `Port Scan` / `Unknown/Unclassified`), thực hiện triage thủ công (`Ghi triage Unclassified`) và **Xuất báo cáo JSON** (xác minh `journal_integrity = PASS` và `max_batch_online_difference = 0,0`).
   - Kết quả đối chứng Chrome E2E lưu tại [v12_web_mixed_demo_verification.json](../reports/v12_web_mixed_demo_verification.json).
3. **Khi chạy trên máy sạch từ Git / ZIP bàn giao (không có artifact riêng hoặc không có VMware)**:
   - Khung Mixed-Traffic AI V12 tự động giữ trạng thái an toàn fail-closed (`503` / thông báo thiếu artifact `.skops` riêng, không giả lập dự đoán).
   - Kéo xuống khung **V10 Synthetic Replay** ngay trên cùng trang `/automated-lab` (hoặc chọn tab `Synthetic Replay`), chọn số vòng và nhấn **Bắt đầu replay tự động** -> **Xuất báo cáo JSON** để trình diễn trọn vẹn luồng SSE + Red/Blue/SOC (`5 flow fixture`, `0` cảnh báo AI xác minh).

---

## 3. Kịch bản trình diễn 9 bước trên `/vmware-session`

**Diễn tập trên máy đang mở dịch vụ.** Đọc `/api/v1/health` của FastAPI và mở `/vmware-session` trên frontend. Với phiên V9-3 đã dừng, kiểm tra HEALTHY, ngưỡng 0,40, hai flow và hai ứng viên; tải lại JSON và đối chiếu SHA-256 với `browser_export_sha256` trong [số liệu V9-3](../reports/vmware_v93_verification.json). Có thể minh họa START/STOP từ lịch sử phiên. Để trình bày khi thiếu VM, dùng quy trình một vòng replay trong [readme.txt](../readme.txt), hoặc mở tóm tắt PDF khi máy chưa cài dependency.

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

## 4. Hậu kiểm G6

**Đọc JSON khi demo.** Bộ lọc UID và ứng viên chọn tối đa 50 bản ghi mới nhất khớp truy vấn. Nút cụm chỉ lọc tiếp trong trang đó. Số trên nút đếm ứng viên, điểm max cũng tính trên ứng viên. Khi STOP, bản tải xuống chứa mọi bản ghi của phiên, kể cả các dòng ngoài bộ lọc. `summary_scope.latency_summary = all_exported_records`; `summary_scope.telemetry_health = page_summary_range`. Ví dụ fixture 55 dòng có ID từ 1 đến 55 cho latency trên 55 dòng và telemetry trên 5 dòng có ID từ 51 đến 55. Nếu triage thay đổi làm số đếm không khớp giữa các trang, tải lại báo cáo sau khi triage hoàn tất.

Trước START, khóa mục đích calibration hoặc acceptance, model, đồng hồ và hash hồ sơ. Sau STOP, niêm phong sự kiện thực tế bằng `seal-session`, xuất hai phiếu mù, khóa kết quả hòa giải rồi đánh giá v1/v2 trên cùng journal. Các lệnh PowerShell và điều kiện dừng được ghi trong [phiếu thực nghiệm G6](DA005_G6_OPERATOR_WORKSHEET.md).

Khi G6 chưa đủ nhãn, trình chiếu [kết quả capture giữ kín và giới hạn](DA005_RESEARCH_REPORT_V8.md). Kiểm tra kỹ thuật có thể lặp bằng `node scripts/continuous-sensor-smoke.mjs MODEL_SHA` tại `frontend/` sau tiền kiểm và khởi chạy với thư mục phiên mới. Script mở Chrome, quan sát lưu lượng SSH kiểm tra sức khỏe cảm biến, tải lại, dừng và kiểm tra báo cáo.

---

## 5. Dự phòng và xử lý sự cố minh bạch

- **Nếu chế độ Continuous gặp gián đoạn kết nối SSH tạm thời**: Giao diện hiển thị `Đang nối lại SSH`; có thể dùng **Tiếp tục từ checkpoint** mà không trùng hoặc mất con trỏ SQLite.
- **Nếu cảm biến báo `DEGRADED` (`zeek_bad_responder_checksum_detected`)**: Kiểm tra lại `redef ignore_checksums = T;` trong `local.zeek` và deploy lại Zeek trước khi đánh giá mô hình.
- **Nếu Demo tại hội đồng không có mạng VMware tại chỗ**: Sử dụng đường dẫn `/new-log-review` hoặc `/automated-lab` kèm công bố rõ đây là dữ liệu lịch sử / `SYNTHETIC REPLAY` — tuyệt đối không gọi là phát hiện live.

## Minh chứng corpus V11 ngoại tuyến

Trong môi trường Python của dự án, chạy `python scripts/prepare_iot23_v11.py --output <thu-muc-corpus-ngoai-Git> --verify reports/v11_iot23_manifest.json`. Lần đầu cần kết nối tới CTU, các lần kế tiếp có thể tái tạo từ cache. Đối chiếu digest in ra với [báo cáo V11](DA005_V11_RESEARCH.md) và chứng cứ trong handoff. Demo VMware V10 dùng launcher ở mục 2.

Để tái lập benchmark V11, dùng `python -m pip install -r requirements-v11-research.txt`. Chạy `python scripts/benchmark_iot23_v11.py select --corpus <corpus> --artifacts <thu-muc-moi>`. Ghi riêng SHA-256 lock in ra trước khi chấm TEST. Chạy `python scripts/benchmark_iot23_v11.py evaluate --corpus <corpus> --artifacts <thu-muc-model> --lock-sha256 <sha-lock> --v1 <v1.json> --v2 <v2.json> --report <json-moi> --evidence-dir <thu-muc-moi-ngoai-Git>`. Để tái lập đúng artifact lần này, dùng `selection-01` và pin trong handoff. Một lượt fit mới có thể có SHA archive khác. [So sánh và giới hạn](DA005_V11_RESEARCH.md)

## Trình diễn từ ZIP cuối kỳ

1. Giải nén vào một thư mục mới. Tại thư mục chứa `SHA256SUMS.txt`, mở PowerShell và kiểm từng mục trước khi chạy.

   ```powershell
   foreach ($line in (Get-Content SHA256SUMS.txt)) {
     $pin, $name = $line -split '  ', 2
     if ((Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash -ne $pin) { throw "Sai SHA-256: $name" }
   }
   Set-Location San-pham
   py -3.12 -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements-app.txt "numpy==2.5.4"
   .\.venv\Scripts\python.exe -m pytest -q tests
   Push-Location frontend
   npm.cmd ci
   npm.cmd run build
   Pop-Location
   ```

2. Để chạy bản sạch, tại terminal hiện tại dùng `.\.venv\Scripts\python.exe -m uvicorn api.main:app --app-dir src --host 127.0.0.1 --port 8000`. Mở terminal thứ hai trong `San-pham/frontend` và chạy `npm.cmd run start`. Mở `http://127.0.0.1:3000/automated-lab`, chọn **Synthetic Replay (V10)**, một vòng, rồi **Bắt đầu replay tự động**. Khi phiên hoàn thành, xuất JSON và xem nguồn synthetic cùng số flow mạng thật bằng 0. Nếu catalog Mixed AI báo thiếu artifact thì bản sạch đang hoạt động đúng thiết kế.

3. Trên laptop lab, dùng môi trường V11 đã ghim theo `requirements-v11-research.txt`. Đặt `$env:DA005_PRIVATE_ROOT = Read-Host 'Thư mục riêng chứa corpus và mô hình'` trong terminal backend. Dùng mục 1 và 2 để tiền kiểm và khởi chạy đúng profile. Truy cập giao diện qua localhost cổng 3000. Với Mixed AI, chọn Direct/UCB1 hoặc Two-Stage/Random, chạy và ghi triage một ứng viên. Tải lại tab, kiểm tra triage, xuất JSON và đối chiếu tổng số dòng, SHA-256 và trường sai lệch batch/online. Với giám sát live, theo mục 3, chỉ START sau HEALTHY, dùng kiểm tra sensor lành tính, STOP rồi xuất báo cáo.

4. Khi cổng bận, xác định dịch vụ hiện hữu trước khi chạy thêm. Nếu hash sai hoặc sensor chưa HEALTHY, lưu thông báo và chuyển sang V10. Nếu backend Mixed khởi động lại, phiên replay trong bộ nhớ có thể hết hạn. Xuất JSON trước khi tắt backend. Quy trình nghiệm thu G6 cần hai người đánh giá độc lập và hồ sơ riêng. [Phiếu vận hành G6](DA005_G6_OPERATOR_WORKSHEET.md)

Giải nén, kiểm SHA-256 rồi chạy hai terminal theo `readme.txt`. Đối với Mixed AI, đặt `DA005_PRIVATE_ROOT` trên backend tới kho đã duyệt. Khi thiếu artifact, dùng V10 Synthetic Replay trong cùng trang. Đối với G6, dành hai phiên nghiệm thu riêng cho đối chứng và hoạt động an ninh do người được phép kiểm soát. [Chỉ dẫn bàn giao](DA005_FINAL_SUBMISSION.md)
