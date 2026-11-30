DA005 — SENTINEL LAB | BẢN BÀN GIAO V12 GỬI GVHD
30/11/2026 · Master Plan v1.4 · Hạn nộp chính thức 04/12/2026

1. Mở hồ sơ

   Giải nén ZIP vào một thư mục mới có đường dẫn ngắn, ví dụ C:\DA005_V12.
   Mở Bao-cao/DA005_Tom_tat_V12_GVHD.pdf để xem tóm tắt V11–V12, số liệu và hai hình trong 2 trang.
   Báo cáo Word đầy đủ là Bao-cao/DA005_Bao_cao_V12_GVHD.docx (giữ nguyên Chương 1–5 & Phụ lục A–C bản V10, bổ sung Phụ lục D cho V11–V12).
   Dàn ý 12 slide bảo vệ và bố cục Poster A0 tại Bao-cao/DA005_SLIDE_AND_POSTER_OUTLINE_V12.md.

   readme.txt              Danh mục, cách cài đặt và các bước kiểm tra V12.
   VERSION.txt             Nhánh và SHA của sản phẩm V12, SHA của Word/PDF/Outline.
   SHA256SUMS.txt          SHA-256 của từng tệp trong gói, trừ chính danh sách.
   Bao-cao/                Word V12, tóm tắt PDF 2 trang V12, dàn ý Slide & Poster A0.
   San-pham/               Mã nguồn từ Git, cấu hình mẫu, tài liệu, tests.
   San-pham/reports/       Số liệu công khai và kết quả tổng hợp đã lọc.
   San-pham/docs/figures/  Ảnh Chrome V12 đã lọc dữ liệu nhạy cảm (v12-mixed-ai-demo.png, v12-vmware-session.png).

   Nếu đang đọc từ GitHub, gốc repository tương ứng với San-pham/.
   Nhánh tích hợp: codex/da005-integrated-20261129 (SHA cụ thể xem tại VERSION.txt).
   Gói V10 trước đó (DA005_V10_GVHD.zip) vẫn được bảo toàn nguyên vẹn.

2. Chạy demo dự phòng trên Windows không cần VMware (và kích hoạt Mixed AI V12 khi có artifact)

   Cần Python 3.12 (CI dùng 3.12.9), Node.js và npm (CI frontend dùng Node 20),
   PowerShell và trình duyệt. API dùng FastAPI/Uvicorn, pandas, scikit-learn và SQLite.
   Frontend dùng Next.js 14.2.28, React 18 và TypeScript. Chọn NumPy 2.5.4 đã kiểm chứng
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

   Nếu máy demo đã có dịch vụ DA005 trên 3000/8000, dùng hai URL trên trực tiếp.

3. Trình diễn giám sát live trên laptop lab đã cấu hình (`/vmware-session`)

   Mở http://127.0.0.1:3000/vmware-session. Kiểm tra trạng thái cảm biến (HEALTHY, Zeek 8.0.11),
   reader tối thiểu quyền, model và phiên trước khi thao tác. Giao diện V10 (v93-demo: v1 ngưỡng 0,40
   mặc định, v2 ngưỡng 0,15 opt-in) được bảo toàn nguyên vẹn; nút lọc cụm lọc trên tối đa 50 dòng mới nhất,
   JSON export bao gồm toàn bộ bản ghi phiên và kiểm tra SHA-256.
   Khi khởi động lab từ trạng thái tắt, dùng scripts/launch_local_demo.ps1 qua lệnh tại
   docs/DA005_DEMO_RUNBOOK.md (chạy -CheckOnly trước khi khởi động).

4. Tài liệu nghiên cứu, số liệu V11–V12 và G6

   docs/DA005_MASTER_PLAN.md                Kế hoạch tổng thể v1.4 và cổng nghiệm thu G0–G7.
   docs/DA005_SLIDE_AND_POSTER_OUTLINE_V12.md Dàn ý 12 Slide bảo vệ & bố cục Poster A0 V12.
   docs/DA005_V11_6_MODEL_IMPROVEMENT.md    Mở rộng corpus 395.773 flow & cải thiện đa lớp.
   docs/DA005_V11_7_DOMAIN_ADAPTATION.md    Đính chính provenance V11-7a & thích ứng miền 0/28 FP.
   docs/DA005_V11_8_FINAL_INTEGRATION.md    Runtime V11-7, Chrome live benign 0/2, 4 luồng & DoS 17-1.
   docs/DA005_ACCEPTANCE_MATRIX.md          Ma trận nghiệm thu G0–G7 cập nhật V12.
   docs/DA005_SYSTEM_ARCHITECTURE.md        Kiến trúc Zero-Leakage V10–V12.
   docs/DA005_DEMO_RUNBOOK.md               Hướng dẫn trình diễn `/vmware-session` & `/automated-lab`.
   reports/v11_7_heldout_evaluation.json    So sánh Binary vs Multiclass Macro F1 & VMware 0/28 FP.
   reports/v11_8_dos_root_cause_analysis.json Phân tích gốc rễ DoS/DDoS 17-1 (7.040/7.040 nhị phân).
   reports/v12_web_mixed_demo_verification.json Chứng cứ Chrome E2E 7 tuyến & Dual-AI V12.

   G6 = PENDING_STUDENT_EVIDENCE. Tất cả kết quả VMware hiện tại mới chứng minh tỷ lệ cảnh báo giả
   0/28 (lưu trữ) và 0/2 (live) trên lưu lượng bình thường; đo Attack Recall tấn công thật trên VMware
   cần người có thẩm quyền vận hành phiên acceptance, đồng hồ UTC độc lập và 2 người gán nhãn mù.

5. Phạm vi gói và kiểm tra tính toàn vẹn SHA-256

   Gói gồm mã nguồn Git tại checkpoint V12-3, báo cáo Word V12, tóm tắt PDF 2 trang V12,
   dàn ý slide/poster, hình đã lọc, VERSION.txt và SHA256SUMS.txt. Dữ liệu VMware riêng, khóa SSH,
   model .skops/.json cục bộ, SQLite và ba tệp corpus gốc quá khổ (2 CSV UNSW-NB15 và 1 binetflow CTU-13)
   không đưa vào ZIP để giữ gói gọn và an toàn.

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
