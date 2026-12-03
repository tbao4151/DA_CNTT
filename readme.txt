DA005 — SENTINEL LAB | HỒ SƠ CUỐI KỲ 2026
Master Plan v1.4 · Sản phẩm V12 · Hạn theo kế hoạch của Khoa 04/12/2026

1. Mở hồ sơ
   Bao-cao/DA005_BAO_CAO_CUOI_KY_2026.pdf là báo cáo đầy đủ; bản Word cùng tên.
   Bao-ve/DA005_BAO_VE_2026.pptx gồm 13 slide và ghi chú trình bày.
   Bao-ve/DA005_POSTER_2026.pptx dùng kích thước gốc của mẫu Khoa. Mỗi tệp có một PDF dự phòng.
   San-pham/ chứa source, tài liệu, số liệu JSON và các công cụ đánh giá.
   Hanh-chinh/HUONG_DAN_NOP.txt ghi cách bổ sung scan, xác nhận của GVHD và nộp.
   VERSION.txt định danh commit mã nguồn và tình trạng đính kèm bản scan kế hoạch.
   Khi đọc hướng dẫn từ Git hoặc San-pham, bắt đầu lệnh ngay tại gốc mã nguồn.

2. Chạy demo dự phòng trên Windows không cần VMware (và kích hoạt Mixed AI V12 khi có artifact)

   Cần Python 3.12 (CI dùng 3.12.9), Node.js và npm (CI frontend dùng Node 20),
   PowerShell và trình duyệt. API dùng FastAPI/Uvicorn, pandas, scikit-learn và SQLite.
   Frontend RC dùng Next.js 15.5.29, React 18 và TypeScript. Chọn NumPy 2.5.4 đã kiểm chứng
   (Windows Application Control trên máy demo chặn DLL của NumPy 2.5.5 dù pip check đạt).

   Từ thư mục đã giải nén:
     cd San-pham
     py -3.12 -m venv .venv
     .\.venv\Scripts\python.exe -m pip install -r requirements-app.txt "numpy==2.5.4"
     .\.venv\Scripts\python.exe -m pip check
     cd frontend
     npm.cmd ci
     npm.cmd run build
     cd ..

   (Tùy chọn nếu chạy thêm chế độ V12 Mixed-Traffic AI với model .skops V11-7 khóa riêng:
     .\.venv\Scripts\python.exe -m pip install -r requirements-v11-research.txt)

   Nếu cổng 3000 hoặc 8000 đã có listener, kiểm tra trong PowerShell trước khi mở demo:
     Get-NetTCPConnection -State Listen -LocalPort 3000,8000 | Select-Object LocalPort,OwningProcess
   Với mỗi PID, nhập số vừa thấy rồi đối chiếu executable, tiến trình cha và lệnh khởi động:
     $listenerId = Read-Host 'PID dang lang nghe'
     Get-CimInstance Win32_Process -Filter "ProcessId = $listenerId" | Select-Object ProcessId,ParentProcessId,CreationDate,ExecutablePath,CommandLine
   Đối chiếu PID và giờ khởi động với terminal của nhóm, SHA đã ghi lúc build/start và SHA chọn để demo.
   Kiểm tra git rev-parse HEAD tại checkout gốc. Nếu checkout đã đổi revision kể từ khi build/start, build và khởi động lại từ bản đã kiểm.
   Với ZIP, kiểm VERSION.txt và SHA256SUMS.txt theo mục 5. Đối chiếu thư mục build frontend,
   terminal đã khởi động backend, model, profile và SHA-256 với hồ sơ của phiên. Health chỉ xác nhận API có đáp ứng.
   Nếu chưa xác định được phiên bản, dùng Ctrl+C trong đúng terminal do nhóm mở rồi chạy lại từ bản đã kiểm.
   Nếu chưa rõ chủ tiến trình, giữ nguyên PID và liên hệ người vận hành trước khi sử dụng cổng.

   Terminal 1, tại San-pham:
     .\.venv\Scripts\python.exe -m uvicorn api.main:app --app-dir src --host 127.0.0.1 --port 8000

   Terminal 2, tại San-pham/frontend:
     npm.cmd run start -- --hostname 127.0.0.1 --port 3000

   Kiểm tra http://127.0.0.1:8000/api/v1/health trả status "ok".
   Mở http://127.0.0.1:3000/automated-lab:
   - Nếu chạy từ ZIP sạch (không có thư mục dữ liệu & .skops V11-7 riêng): khung V12 Mixed-Traffic AI
     hiển thị thông báo thiếu artifact và giữ an toàn fail-closed (HTTP 503 khi gọi POST), không giả lập AI.
     Kéo xuống khung V10 Synthetic Replay trên cùng trang, chọn 1 vòng, bấm "Bắt đầu replay tự động",
     chờ completed và "Xuất báo cáo JSON" (5 flow fixture, 6 sự kiện, 0 flow mạng thật, 0 cảnh báo AI xác minh).
   - Nếu chạy trên laptop lab đã cấu hình đầy đủ artifact V11-7 & corpus: dùng ngay khung V12
     Mixed-Traffic AI phía trên để chọn model (v11_7_direct hoặc v11_7_two_stage), chiến lược Red Team
     (ucb1 hoặc random), bộ dữ liệu nguồn, xem SSE realtime, triage Unclassified và xuất JSON SHA-256.
   Dừng các terminal do mình mở bằng Ctrl+C khi kết thúc.

3. Trình diễn giám sát live trên laptop lab đã cấu hình (`/vmware-session`)

   Mở http://127.0.0.1:3000/vmware-session. Kiểm tra trạng thái cảm biến (HEALTHY, Zeek 8.0.11),
   reader tối thiểu quyền, model và phiên trước khi thao tác. Giao diện V10 (v93-demo: v1 ngưỡng 0,40
   mặc định, v2 ngưỡng 0,15 opt-in) được bảo toàn nguyên vẹn; nút lọc cụm lọc trên tối đa 50 dòng mới nhất,
   JSON export bao gồm toàn bộ bản ghi phiên và kiểm tra SHA-256.
   Khi khởi động lab từ trạng thái tắt, dùng scripts/launch_local_demo.ps1 qua lệnh tại
   docs/DA005_DEMO_RUNBOOK.md (chạy -CheckOnly trước khi khởi động).

4. Tài liệu nghiên cứu, số liệu V11–V12 và G6

   docs/DA005_MASTER_PLAN.md                Kế hoạch tổng thể v1.4 và cổng nghiệm thu G0–G7.
   docs/DA005_SLIDE_AND_POSTER_OUTLINE_V12.md Dàn ý ban đầu và kích thước poster xác minh theo mẫu Khoa.
   docs/DA005_V11_6_MODEL_IMPROVEMENT.md    Mở rộng corpus 395.773 flow & cải thiện đa lớp.
   docs/DA005_V11_7_DOMAIN_ADAPTATION.md    Đính chính provenance V11-7a & thích ứng miền 0/28 FP.
   docs/DA005_V11_8_FINAL_INTEGRATION.md    Runtime V11-7, Chrome live benign 0/2, 4 luồng & DoS 17-1.
   docs/DA005_ACCEPTANCE_MATRIX.md          Ma trận nghiệm thu G0–G7 cập nhật V12.
   docs/DA005_SYSTEM_ARCHITECTURE.md        Kiến trúc Zero-Leakage V10–V12.
   docs/DA005_DEMO_RUNBOOK.md               Hướng dẫn trình diễn `/vmware-session` & `/automated-lab`.
   reports/v11_7_heldout_evaluation.json    So sánh Binary vs Multiclass Macro F1 & VMware 0/28 FP.
   reports/v11_8_dos_root_cause_analysis.json Phân tích gốc rễ DoS/DDoS 17-1 (7.040/7.040 nhị phân).
   reports/v11_rc_subtype_benchmark.json    Ablation trên 65.203 flow validation; ứng viên chưa được chọn.
   reports/v12_web_mixed_demo_verification.json Chứng cứ Chrome E2E 7 tuyến & Dual-AI V12.

   G6 = PENDING_STUDENT_EVIDENCE. V11-7 ghi 0/28 ứng viên trên nhóm lưu trữ và 0/2 mỗi mô hình
   trên hai phiên live lành tính. Lần kiểm tra v1 cuối kỳ ghi 1/1 ứng viên chưa phân xử. Đo Attack Recall live
   cần người có thẩm quyền vận hành phiên acceptance, đồng hồ UTC độc lập và 2 người gán nhãn mù.

5. Dữ liệu và kiểm tra toàn vẹn

   Các ví dụ PowerShell dùng "$HOME/DA005-private" cho thư mục dữ liệu riêng ngoài Git.
   Với lab đã cấu hình, dùng đường dẫn hiện có trong profile cho evidence, model, journal và STOP.
   Trong JSON và trên giao diện, nhập đường dẫn tuyệt đối đã xác minh trên máy.

   Dataset Mode cần CSV chuẩn. Từ San-pham có thể dùng python scripts/download_unsw_nb15.py
   để tải file có kiểm tra SHA-256. Suy luận UNSW cần artifact cục bộ tin cậy.
   Mixed AI V12 cần kho riêng qua DA005_PRIVATE_ROOT và có thể đặt DA005_V11_7_ARTIFACTS_DIR,
   DA005_V11_6_CORPUS_DIR đến các thư mục tuyệt đối ngoài mã nguồn. V10 Synthetic Replay dùng được trên máy sạch.
   Tệp Khong-dua-vao-goi/DANH_MUC_LOAI_TRU.txt ghi các loại dữ liệu, artifact và cấu hình giữ ngoài ZIP.

   Gói RC kèm sáu mô-đun kiểm thử công khai. Từ San-pham, dùng
     .\.venv\Scripts\python.exe -m pytest -q tests
   để kiểm tra CSV, Zeek, replay, kiểm soát model và vòng đời Mixed AI.

   Sau giải nén, chạy tại thư mục chứa VERSION.txt để kiểm từng tệp:
     $ErrorActionPreference = 'Stop'
     Get-Content -Encoding UTF8 SHA256SUMS.txt | ForEach-Object {
       $sha, $path = $_ -split '  ', 2
       if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $sha) {
         throw "Sai SHA-256: $path"
       }
     }

   Trạng thái cổng chính thức G0–G7 (Master Plan v1.4):
     G0 = PARTIAL | G1 = PARTIAL | G2 = PARTIAL | G3 = PASS | G4 = PASS | G5 = PASS | G6 = PENDING_STUDENT_EVIDENCE | G7 = PARTIAL
