DA005 — SENTINEL LAB | BẢN BÀN GIAO GỬI GVHD GÓP Ý
30/11/2026 · Master Plan v1.2 · Hạn nộp chính thức 04/12/2026

1. Mở hồ sơ

   Giải nén ZIP vào một thư mục mới có đường dẫn ngắn, ví dụ C:\DA005.
   Mở Bao-cao/DA005_Tom_tat_GVHD.pdf để xem số liệu và hai hình trong 2 trang.
   Báo cáo đầy đủ để đọc và góp ý là Bao-cao/DA005_Bao_cao_V9-3_GVHD.docx.
   Chương 4 trình bày thực nghiệm, Phụ lục C có số liệu V9-3. Cả hai tài
   liệu đều có thể đọc khi máy không nối mạng.

   readme.txt              Danh mục, cách cài đặt và các bước kiểm tra.
   VERSION.txt             Nhánh và SHA của sản phẩm, SHA của hồ sơ bàn giao.
   SHA256SUMS.txt          SHA-256 của từng tệp trong gói, trừ chính danh sách.
   Bao-cao/                Báo cáo Word đầy đủ và tóm tắt PDF hai trang.
   San-pham/               Mã nguồn từ Git, cấu hình mẫu, tài liệu, tests.
   San-pham/reports/       Số liệu công khai và kết quả tổng hợp đã lọc.
   San-pham/docs/figures/  Hai ảnh Chrome của bản V9-3.

   Nếu đang đọc từ GitHub, gốc repository tương ứng với San-pham/.
   Checkpoint mã sản phẩm: 394a28375d6d70f92732fe32ce286a6723e1340c.
   Nhánh: codex/da005-integrated-20261129
   https://github.com/tbao4151/DA_CNTT/commit/394a28375d6d70f92732fe32ce286a6723e1340c

2. Chạy demo dự phòng trên Windows không cần VMware

   Cần Python 3.12 (CI dùng 3.12.9), Node.js và npm (CI frontend dùng Node
   20), PowerShell và trình duyệt. Cần mạng hoặc cache package ở lần cài
   đầu. API dùng FastAPI/Uvicorn, pandas, scikit-learn và SQLite của Python.
   Frontend dùng Next.js 14.2.28, React 18 và TypeScript. Danh mục Python:
   requirements-app.txt và requirements.txt (dải phiên bản). npm ci dùng
   frontend/package-lock.json. Lệnh dưới chọn NumPy 2.5.4 đã chạy trên máy
   demo. Windows Application Control trên máy này chặn DLL của NumPy 2.5.5
   dù pip check đạt. Giữ chính sách máy như hiện tại.

   Từ thư mục đã giải nén:
     cd San-pham
     py -3.12 -m venv .venv
     .\.venv\Scripts\python.exe -m pip install -r requirements-app.txt "numpy==2.5.4"
     .\.venv\Scripts\python.exe -m pip check
     cd frontend
     npm.cmd ci
     npm.cmd run build
     cd ..

   Terminal 1, tại San-pham:
     .\.venv\Scripts\python.exe -m uvicorn api.main:app --app-dir src --host 127.0.0.1 --port 8000

   Terminal 2, tại San-pham/frontend:
     npm.cmd run start -- --hostname 127.0.0.1 --port 3000

   Kiểm tra http://127.0.0.1:8000/api/v1/health trả status "ok".
   Mở http://127.0.0.1:3000/automated-lab, chọn 1 vòng, bấm “Bắt đầu replay
   tự động”, chờ completed và “Xuất báo cáo JSON”. Kết quả mong đợi: 5 flow
   fixture, 6 sự kiện, 0 flow mạng thật, 0 cảnh báo AI xác minh. Red Team lập
   kế hoạch; bước Blue trong chế độ này chỉ ghi sự kiện mô phỏng.
   Dừng các terminal do mình mở bằng Ctrl+C khi kết thúc.

   Nếu máy demo đã có dịch vụ DA005 trên 3000/8000, dùng hai URL trên trực
   tiếp. Nếu cả hai dịch vụ đều vắng mặt, mới khởi động chế độ đã chọn.
   Khi gặp cổng có chủ khác, kiểm tra tiến trình trước khi thao tác.

3. Trình diễn trên laptop lab đã cấu hình

   Mở http://127.0.0.1:3000/vmware-session. Kiểm tra trạng thái cảm biến,
   reader, model và phiên trước khi thao tác. Để diễn tập trên phiên V9-3
   đã STOP, xem 2 flow/2 ứng viên, thử lọc cụm, tải báo cáo và đối chiếu
   digest trong reports/vmware_v93_verification.json. Giao diện chỉ lọc cụm
   trên tối đa 50 dòng mới nhất khớp truy vấn. JSON bao gồm toàn phiên.
   Các UID, journal và bản tải có thông tin theo phiên thuộc kho riêng.

   Khi khởi động lab từ trạng thái tắt, dùng scripts/launch_local_demo.ps1
   qua lệnh tại docs/DA005_DEMO_RUNBOOK.md mục 1–2. Launcher cần VMware
   Host-only đã xác nhận, Zeek và reader được cấp quyền, OpenSSH với khóa host
   đã ghim, profile/manifest/model đã duyệt ngoài Git và thư mục phiên riêng.
   Chạy -CheckOnly trước khi khởi động. v1 mặc định dùng ngưỡng 0,40. v2 dùng
   ngưỡng 0,15 khi chọn đúng profile và bật -AllowExperimentalV2Model.
   Máy chưa có hồ sơ lab riêng có thể dùng trọn vẹn phần 2 và báo cáo PDF.

4. Kiểm tra kết quả nghiên cứu và G6

   docs/DA005_RESEARCH_REPORT_V8.md          Báo cáo nghiên cứu, gồm kết quả V9.
   docs/DA005_ACCEPTANCE_MATRIX.md           Tiêu chí và trạng thái G0–G7.
   docs/DA005_SYSTEM_ARCHITECTURE.md         Luồng Red, Blue, Alert Engine, SOC.
   docs/DA005_G6_OPERATOR_WORKSHEET.md       Thu nhận, niêm phong, gán nhãn.
   reports/zeek_v8_34_1_error_by_label.json  Kết quả theo nhóm nhãn IoT-23.
   reports/zeek_v8_paired_capture_eval.json  Số đếm và chỉ số sáu phương án.
   reports/vmware_v93_verification.json      Fixture, replay và telemetry kỹ thuật.

   34-1 có 23.145 flow theo nhãn công bố. V1 phát hiện 14.268/21.222 flow
   độc hại, v2 phát hiện 5.222/21.222. Phiên VMware kỹ thuật V9-3 có hai
   ứng viên chưa phân loại. Trung vị suy luận 0,1051 ms và trung vị từ reader
   tới kết quả 24,658 ms đo hai giai đoạn xử lý phần mềm.

   G6 = PENDING_STUDENT_EVIDENCE. Người phụ trách khóa phạm vi, vai trò,
   model, đồng hồ và mục đích acceptance trước START. Sau hoạt động do người
   có thẩm quyền điều khiển, dùng UTC sự kiện độc lập, journal đã STOP và
   toolkit theo worksheet. Hai người gán nhãn mù khóa phiếu riêng, hòa giải
   trên chứng cứ và xác minh chuỗi hash trước khi tính chỉ số. Hai hồ sơ
   calibration hiện có chỉ dùng để minh họa phương pháp.

5. Phạm vi gói và kiểm tra tính toàn vẹn

   Gói phục vụ góp ý gồm source Git, mô hình kiến trúc, báo cáo, hình và
   cấu hình dependency. Dữ liệu VMware, SSH, model/profile cục bộ và phiếu
   riêng do nhóm giữ tại lab. Ba tệp corpus gốc (hai CSV UNSW-NB15 và một
   binetflow CTU-13) được lược khỏi ZIP; có thể lấy đúng bản từ data/raw/
   tại checkpoint Git nêu trên nếu cần chạy Dataset Mode. Hướng dẫn tạo
   artifact UNSW phục vụ Dataset Mode ở README.md. Replay tại mục 2 dùng
   fixture tích hợp. Thư mục .venv, node_modules và .next được tạo khi cài.

   Sau giải nén, chạy tại thư mục chứa VERSION.txt để kiểm từng tệp:
     $ErrorActionPreference = 'Stop'
     Get-Content -Encoding UTF8 SHA256SUMS.txt | ForEach-Object {
       $sha, $path = $_ -split '  ', 2
       if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $sha) {
         throw "Sai SHA-256: $path"
       }
     }

   Các kết quả CI gắn với SHA sản phẩm. G0/G1/G2/G7 còn PARTIAL, G3/G4/G5
   đạt tiêu chí kỹ thuật. Hồ sơ nộp chính thức còn cần nhận xét và xác nhận
   của nhóm/GVHD cùng kết quả G6 khi đủ bằng chứng.
