# Sentinel Lab — Phân tích nhật ký mạng và phát hiện tấn công bằng AI

**Đề tài DA005 · Dự án CNTT · Trường Đại học Tôn Đức Thắng**

Nguyễn Văn Thiên Bảo (52300179) và Đặng Triệu Vỹ (52300274) · GVHD Trương Đình Tú

Sentinel Lab là nguyên mẫu Mini-SIEM phục vụ giám sát và điều tra nhật ký kết nối mạng. Với mỗi kết nối do Zeek ghi nhận, người vận hành có thể xem điểm mô hình, ngưỡng đã áp dụng và bản ghi làm căn cứ cho cảnh báo. Đề tài khảo sát khả năng chuyển kết quả học từ dữ liệu công khai sang mạng VMware Host-only của nhóm.

**Hồ sơ cuối kỳ V12-RC-H4, ngày 04/12/2026** gồm báo cáo 75 trang, bộ 13 slide, poster và mã nguồn có hướng dẫn chạy. Nhánh phát hành chính thức là `main`. [Đọc báo cáo PDF](BAO_CAO/Bao-cao/DA005_BAO_CAO_CUOI_KY_2026.pdf) · [Tải ZIP](BAO_CAO/Goi-nop/52300179_52300274.zip?raw=true) · [Word, slide, poster và biên bản kiểm chứng](BAO_CAO/README.md)

## Kiến trúc và chức năng

~~~mermaid
flowchart LR
    Z["Zeek conn.log"] --> I["Đọc tăng dần và chuẩn hóa"]
    I --> M["Blue Team · suy luận và áp ngưỡng"]
    M --> J["SQLite · UID, điểm và chứng cứ"]
    J --> A["FastAPI"]
    A --> S["Next.js · điều tra, triage và xuất báo cáo"]
~~~

| Chế độ | Điểm vào | Dữ liệu và kết quả |
|---|---|---|
| Phát lại tổng hợp | `/automated-lab` → V10 Synthetic Replay | Fixture đi kèm giúp chạy thử giao diện, vòng phát lại và xuất báo cáo trên máy cá nhân. |
| Mixed-Traffic AI | `/automated-lab` | UCB1 hoặc chính sách ngẫu nhiên chọn mẫu. Blue Team chấm với artifact V11-7 đã khóa. Nhãn được ghép sau phiên để đánh giá. |
| Giám sát trực tiếp | `/vmware-session` | Đọc log mới trong lab có Zeek, ghi checkpoint, chấm điểm, lưu ứng viên và truy ngược về UID. Cần profile lab và model tin cậy. |
| Benchmark UNSW-NB15 | `/` | Xem phân bố dữ liệu và đánh giá trên tập kiểm thử chính thức. Suy luận dùng model riêng cho schema UNSW. |

Backend nằm trong `src/api`, pipeline Zeek trong `src/blue_team_ai`, giao diện web trong `frontend`. `app.py` và `pages` cung cấp giao diện Streamlit tham chiếu. [Kiến trúc hệ thống](docs/DA005_SYSTEM_ARCHITECTURE.md) · [Quy trình demo](docs/DA005_DEMO_RUNBOOK.md)

## Chạy nhanh trên Windows

Cần Python 3.12, Node.js và npm. CI frontend dùng Node 20. Từ gốc repository, hoặc từ `San-pham` nếu dùng ZIP, cài môi trường và dựng ứng dụng một lần.

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-app.txt "numpy==2.5.4"
.\.venv\Scripts\python.exe -m pip check
Push-Location frontend
npm.cmd ci
npm.cmd run build
Pop-Location
~~~

Trong terminal thứ nhất ở gốc mã nguồn, khởi động backend.

~~~powershell
.\.venv\Scripts\python.exe -m uvicorn api.main:app --app-dir src --host 127.0.0.1 --port 8000
~~~

Trong terminal thứ hai, khởi động frontend.

~~~powershell
cd frontend
npm.cmd run start -- --hostname 127.0.0.1 --port 3000
~~~

Mở `http://127.0.0.1:3000/automated-lab`, chọn **V10 Synthetic Replay**, chạy một vòng rồi xuất JSON. Kết quả mẫu gồm 5 flow fixture và 6 sự kiện. Mixed AI chỉ mở khi corpus, khóa lựa chọn và artifact hợp lệ. Có thể kiểm tra backend tại `http://127.0.0.1:8000/api/v1/health`. [Hướng dẫn cài đặt và các chế độ demo](readme.txt)

## Nguồn dữ liệu và tái lập

| Nguồn | Vai trò và cách lấy |
|---|---|
| UNSW-NB15 | 175.341 dòng train và 82.332 dòng test chính thức. Chạy `py -3.12 scripts/download_unsw_nb15.py` để lấy hai CSV và kiểm SHA-256. [Nguồn UNSW](https://research.unsw.edu.au/projects/unsw-nb15-dataset) · [Manifest](data/raw/unsw_nb15/metadata.json) |
| IoT-23 | Corpus Zeek dùng cho huấn luyện và đối chiếu theo capture. Bộ V11.6 có 395.773 flow sạch từ 22 capture. [Bản lưu trữ có DOI](https://zenodo.org/records/4743746) · [Manifest và phân hoạch](reports/v11_6_iot23_manifest.json) · [Quy trình V11.6](docs/DA005_V11_6_MODEL_IMPROVEMENT.md) |
| CTU-13, scenario 7 | Nguồn flow đối chiếu có schema riêng. Chạy `py -3.12 scripts/download_ctu13.py` để lấy tệp gốc về máy. [Nguồn CTU-13](https://www.stratosphereips.org/datasets-ctu13) · [URL tệp, số dòng và SHA-256](data/raw/ctu13_scenario_07/metadata.json) |
| VMware và fixture | Phiên VMware dùng dữ liệu riêng của nhóm. Fixture công khai phục vụ kiểm thử và minh họa quy trình SOC. [Quy trình thu và đánh giá](docs/DA005_G6_OPERATOR_WORKSHEET.md) |

## Kết quả thực nghiệm và giới hạn

| Phép đo | Kết quả và phạm vi diễn giải |
|---|---|
| UNSW-NB15 · Random Forest | Trên 82.332 mẫu test, Attack Recall **98,09%**, F1 **90,57%** tại ngưỡng 0,50. [Kết quả benchmark](reports/official_baseline_metrics.json) |
| IoT-23 · phân loại đa lớp | Trên 42.803 flow đã khảo sát, macro F1 của Direct là **0,3928** và Two-Stage là **0,4881**. Một số capture đã xuất hiện trong nghiên cứu trước nên kết quả mang tính thăm dò. [Đánh giá V11-7](reports/v11_7_heldout_evaluation.json) |
| Mixed-Traffic AI · replay | Hai phiên 18 và 12 flow đều phát hiện 2/2 mẫu Attack. Số dương tính giả lần lượt là 0/16 và 0/10 flow lành tính. [Kiểm chứng trình duyệt](reports/v12_web_mixed_demo_verification.json) |
| VMware · khảo sát trực tiếp | Ba phiên ghi 53 flow. Trong 40 flow được rà soát, 27 Benign và 13 chưa đủ căn cứ phân loại. Attack Recall live và độ trễ từ sự kiện tới cảnh báo còn chờ phép đo độc lập. [Biên bản H4](BAO_CAO/Ho-so/DA005_KIEM_CHUNG.pdf) |

V1 là cấu hình mặc định ở ngưỡng 0,40. V2 ở ngưỡng 0,15 và các model V11 cần bật riêng. G3–G5 đạt trong phạm vi kỹ thuật đã kiểm tra. G0/G1/G2/G7 hoàn thành một phần. G6 giữ `PENDING_STUDENT_EVIDENCE`. [Ma trận nghiệm thu](docs/DA005_ACCEPTANCE_MATRIX.md) · [Kế hoạch nghiên cứu v1.4](docs/DA005_MASTER_PLAN.md)

## Kiểm tra bản bàn giao

Từ bản clone Git có commit source ghi trong `BAO_CAO/VERSION.txt`, chạy `py -3.12 scripts/verify_public_dossier.py` để kiểm CRC, SHA-256, mã nguồn và tài liệu trong ZIP. Khi chỉ tải ZIP, đối chiếu mã băm trước khi giải nén. [SHA-256 của ZIP](BAO_CAO/Goi-nop/52300179_52300274.zip.sha256) · [Hướng dẫn nộp](docs/DA005_FINAL_SUBMISSION.md)
