# DA005 — AI Applications in System Log Analysis and Attack Detection

**Môn học:** Dự án CNTT — Đại học Tôn Đức Thắng (TDTU)  
**Mã đề tài:** DA005 — Ứng dụng AI trong phân tích nhật ký hệ thống và phát hiện tấn công  
**Nhóm:** Nguyễn Văn Thiên Bảo (52300179) & Đặng Triệu Vỹ (52300274)  
**Giảng viên hướng dẫn:** Trương Đình Tú

Hồ sơ cuối kỳ gồm báo cáo Word/PDF đầy đủ, 13 slide và poster theo mẫu Khoa. Hướng dẫn chạy bản sạch, điều kiện cho replay AI và cách bổ sung bản scan có chữ ký nằm trong [hồ sơ nộp DA005](docs/DA005_FINAL_SUBMISSION.md).

Bản RC dùng Next.js 15.5.29. Trên bốn capture thẩm định, bỏ cổng khỏi tầng subtype làm Macro F1 trung bình theo capture giảm từ 0,4681 xuống 0,4228. Hệ thống tiếp tục dùng v1 mặc định và V11-7 opt-in. [Benchmark theo capture](reports/v11_rc_subtype_benchmark.json) · [Kiểm chứng phần mềm](reports/v12_rc_verification.json)

## Sentinel Lab: Mini-SIEM + AI + SOC Workflow (Prototype)

**Bàn giao V12 (cập nhật trên nền ổn định V10).** Để mở báo cáo, dàn ý slide/poster, cài bản sản phẩm hoặc chạy demo dự phòng bằng replay, bắt đầu từ [readme.txt](readme.txt) và [Kế hoạch tổng thể v1.4](docs/DA005_MASTER_PLAN.md). Checkpoint V9-3/V10 ổn định được bảo toàn tại `394a28375d6d70f92732fe32ce286a6723e1340c`.

Bản sản phẩm thống nhất **V12** dùng Next.js và FastAPI trên loopback:
- Tại `/automated-lab`, người dùng có thể chạy trực tiếp **Đánh giá Hỗn hợp AI Đa lớp V12** (`v11_7_direct` 9 đặc trưng / `v11_7_two_stage` 15 đặc trưng + Red Team `ucb1`/`random` + SSE + triage `Unclassified` + JSON SHA-256 khi máy có artifact `.skops` khóa) ngay phía trên chế độ dự phòng **V10 Synthetic Replay** (tự động chạy trên máy sạch không cần VMware).
- Tại `/vmware-session`, Zeek Host-only gửi flow liên tục để Blue Team chấm điểm bằng v1 (ngưỡng 0,40 mặc định) hoặc v2 (0,15 opt-in) và xuất chứng cứ SHA-256 sau STOP.

[Khởi động và demo](docs/DA005_DEMO_RUNBOOK.md) · [Dàn ý Slide & Poster V12](docs/DA005_SLIDE_AND_POSTER_OUTLINE_V12.md) · [Kiểm chứng Web E2E V12](reports/v12_web_mixed_demo_verification.json) · [Số liệu và hình cho báo cáo](docs/DA005_RESEARCH_REPORT_V8.md) · [Nghiệm thu G0–G7](docs/DA005_ACCEPTANCE_MATRIX.md).

Nhóm lựa chọn **Network Flow Logs**, thiết kế một **bản mô phỏng Mini-SIEM** với AI phát hiện tấn công và quy trình SOC Analyst. Sản phẩm chạy cục bộ, đọc tệp lưu lượng mạng lịch sử UNSW-NB15, cho phép phân tích tương tác, tạo cảnh báo từ mô hình đã huấn luyện và theo dõi hồ sơ điều tra.

**Phân biệt quan trọng:** Đây là prototype nghiên cứu, không phải SIEM/SOC vận hành thật; bản UNSW-NB15 train/test không cung cấp IP nguồn/đích và thời gian sự kiện gốc. Không được diễn giải thứ tự dòng là timeline thời gian. Các nhãn `label` / `attack_cat` chỉ là ground truth, **không phải input AI**.

## Nghiên cứu Zeek V11–V12

Corpus ngoại tuyến DA005-IoT23-V11.1 (`189.036` flow TRAIN sạch) được mở rộng ở V11-6 sang DA005-IoT23-V11.6 (`395.773` flow trên `22` capture / `14` host tách biệt, công khai đính chính provenance V11-7a `39-1+49-1`), và ở V11-7/V11-8 bổ sung thích ứng miền vô hại VMware (`0/28` FP ngoài TRAIN + `0/2` FP trên live VMware Chrome E2E cho cả `v11_7_direct` và `v11_7_two_stage`), đánh giá hỗn hợp 4 luồng và phân tích gốc rễ `DoS/DDoS`. Bản V12 đưa quy trình đánh giá hỗn hợp đa lớp này lên giao diện web `/automated-lab` ([v12_web_mixed_demo_verification.json](reports/v12_web_mixed_demo_verification.json)) với `0/16` và `0/10` benign FP, `2/2` attack TP và `Journal PASS`, đồng thời vẫn giữ nguyên bản demo ổn định V10 (`v1` 0,40 mặc định / `v2` 0,15 opt-in) và giữ **`G0/G1/G2/G7: PARTIAL`**, **`G3/G4/G5: PASS`**, **`G6: PENDING_STUDENT_EVIDENCE`**. [Báo cáo tổng hợp V11-8](docs/DA005_V11_8_FINAL_INTEGRATION.md) · [Báo cáo V11-7](docs/DA005_V11_7_DOMAIN_ADAPTATION.md) · [Dàn ý Slide & Poster V12](docs/DA005_SLIDE_AND_POSTER_OUTLINE_V12.md) · [Hướng dẫn chạy](docs/DA005_DEMO_RUNBOOK.md)

## Giao diện SOC mới · hướng dẫn người dùng

Dashboard đã được thiết kế lại theo bộ nguyên tắc [UI UX Pro Max](https://github.com/tbao4151/ui-ux-skill): nền sáng có độ tương phản tốt, sidebar navy, KPI dễ đọc, biểu đồ gọn, nhãn trạng thái AI rõ ràng và giải thích ngay trong từng tab. Giao diện Streamlit không làm thay đổi pipeline dự đoán, ngưỡng cảnh báo mặc định hoặc quản lý SQLite.

Đọc **[Hướng dẫn 5 tab và kịch bản thao tác](docs/USING_DASHBOARD.md)** trước khi demo cho GVHD. Trên máy đã chạy server `localhost:8501`, cập nhật mã với `git pull --ff-only` rồi dừng/khởi động lại Streamlit để tải file CSS và cấu hình mới. Với GitHub CI, workflow browser Windows có ảnh chụp giao diện để kiểm tra bố cục dưới artifact `da005-soc-redesign-preview` sau khi chạy thành công.

## Chạy nhanh trên Windows 10/11

Yêu cầu Git và Python 3.12; GitHub Actions được ghim chính xác **Python 3.12.9** trên runner Ubuntu 24.04/Windows 2022 để bản vá này khả dụng. Trên laptop, dùng `py -3.12 --version` để xem bản 3.12.x đã có (muốn khớp tuyệt đối với CI thì cài 3.12.9). Các phiên bản thư viện vẫn theo dải trong `requirements*.txt`, vì vậy môi trường chưa được khóa toàn bộ:

```powershell
git clone https://github.com/tbao4151/DA_CNTT.git
cd DA_CNTT
py -3.12 -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements-app.txt
streamlit run app.py
```

Nếu đang dùng CMD tại `E:\DA_CNTT`, có thể chạy trực tiếp `.venv\Scripts\python.exe -m pip install -r requirements-app.txt` và `.venv\Scripts\python.exe -m streamlit run app.py` mà không cần activate. Nếu `.venv` chưa tạo được, kiểm tra `py -3.12 --version` trước khi cài pip.

Truy cập URL cục bộ Streamlit hiển thị trong terminal (thường là http://localhost:8501). Giao diện mặc định cho phép **khám phá ground truth ngay cả khi chưa có mô hình**; hệ thống không giả lập dự đoán khi chưa train.

Dataset đã có ở `data/raw/unsw_nb15/`. Script tải xác minh SHA-256 **trên tệp `.part` trước khi đổi tên thành CSV chính thức**; tệp tải sai checksum hoặc bị gián đoạn không được giữ dưới tên chính thức. Nếu CSV đích đã tồn tại nhưng sai checksum, script báo lỗi và giữ nguyên tệp để kiểm tra thủ công (không tự xóa/ghi đè). Nếu thiếu:

```powershell
python scripts/download_unsw_nb15.py
```

## Huấn luyện và tạo cảnh báo AI thực sự

```powershell
python scripts/train_siem.py
streamlit run app.py
```

Trước khi huấn luyện, `scripts/train_siem.py` xác minh **SHA-256 và số bản ghi** của cả hai tệp UNSW-NB15 theo giá trị cố định trong `scripts/download_unsw_nb15.py`. Nếu dữ liệu bị thay đổi hoặc thiếu, lệnh dừng **trước khi ghi đè mô hình/metrics**. Không sử dụng `metadata.json` có thể sửa tại máy làm nguồn tin cậy cho checksum. Với bộ dữ liệu khác, cần xây dựng quy trình riêng thay vì sửa checksum để ép huấn luyện.

Lệnh huấn luyện tạo `artifacts/unsw_binary_rf.joblib` và `artifacts/metrics.json` **trên máy của bạn**. Trước khi thay thế các artifact cũ, chương trình ghi hoàn chỉnh cả model và metrics vào thư mục tạm cùng ổ đĩa; nếu quá trình tuần tự hóa thất bại, hai file cũ được giữ nguyên. Sau khi lưu cả hai file, chương trình ghi `artifacts/artifact_manifest.json` chứa SHA-256 của model và metrics. `scripts/verify_local_run.py` kiểm tra manifest **trước khi nạp joblib**, nhằm phát hiện cặp artifact bị thay thế dở dang hoặc bị sửa sau khi lưu. Việc thay thế từng file dùng `os.replace` nhưng **không phải giao dịch nguyên tử cho cả cặp file**: nếu mất điện hoặc lỗi giữa các bước thay thế, verifier sẽ từ chối cặp không khớp manifest cũ; cần huấn luyện lại. Artifact cũ không có manifest vẫn được kiểm chứng theo các chỉ số như trước và được đánh dấu `missing_legacy`, không được tuyên bố đã kiểm chứng SHA-256 cho cặp file. Manifest không có chữ ký số và không bảo vệ trước kẻ có quyền sửa đồng thời cả model lẫn manifest. Những file này được gitignore; chạy train có thể tốn thời gian/bộ nhớ. Chỉ tải model joblib do chính bạn tạo và tin cậy (pickle có thể thực thi mã). Khi thay thế artifact mô hình tại cùng đường dẫn, dashboard dùng thời gian sửa đổi và kích thước tệp để làm mới cache mô hình ở lần chạy lại; nếu sao chép tệp mà giữ nguyên cả hai metadata này, hãy khởi động lại Streamlit để chắc chắn tải đúng mô hình.

Pipeline huấn luyện yêu cầu nhãn `label` đầy đủ, chỉ nhận giá trị 0/1 ở cả train và test; từ chối nhãn thiếu hoặc sai định dạng trước khi fit. Các trường ground truth (`id`, `label`, `attack_cat`) và trường phát sinh từ giao diện/dự đoán (`AI_verdict`, `AI_attack_probability`, `flow_ref`) đều bị loại khỏi đặc trưng học để tránh rò rỉ thông tin khi tái sử dụng bảng đã phân tích.

Khi dự đoán, pipeline xác định xác suất Attack theo nhãn lớp `1` thực tế trong mô hình (không mặc định cột thứ hai), và từ chối mô hình thiếu lớp 0/1 hoặc xác suất không hợp lệ. Huấn luyện yêu cầu có cả hai lớp trong tập train; không tự sửa hay tái huấn luyện model không tương thích.

Sau khi có mô hình: Tab **AI & đánh giá** hiển thị kết quả test chính thức; **Trung tâm cảnh báo** hiển thị điểm dự đoán và tạo case; **SOC case management** lưu hồ sơ, bản chụp các đặc trưng flow (không gồm nhãn gốc hoặc cột AI/UI phát sinh) và lịch sử thay đổi trạng thái vào SQLite tại `runtime/soc_cases.sqlite3` (audit trail cho demo, không chống sửa đổi bởi người có quyền DB). Trong tab **SOC case management**, có thể tải **JSON của một hồ sơ** (metadata, snapshot đặc trưng, lịch sử xử lý) để trình bày khi bảo vệ; đây là bản xuất cục bộ, không có chữ ký số và có thể chứa ghi chú nhạy cảm, không phải chứng cứ pháp lý chống sửa đổi.

## Cấu trúc mã nguồn

**Kiến trúc hiện hành:** [Kiến trúc DA005](docs/DA005_SYSTEM_ARCHITECTURE.md) mô tả cả suy luận trên Zeek live và phân tích dataset ngoại tuyến. Các hướng dẫn Streamlit dưới đây mô tả công cụ ngoại tuyến. [Kiểm kê triển khai](docs/SENTINEL_LAB_IMPLEMENTATION_STATUS.md) và [lịch sử Cyber Lab](docs/CYBER_LAB_ARCHITECTURE.md) ghi lại các giai đoạn phát triển trước đó.

```text
app.py                       Dataset Mode Streamlit / UNSW-NB15
src/siem_ai/                 Legacy-compatible Dataset model, SOC, UI
pages/1_Cyber_Lab.py         Blue Team offline Zeek preview/manual case
pages/2_Red_Team_Lab.py      Red Team non-executing scenario planner
pages/3_New_Log_Review.py    Blue Team pinned NEW-log research review
src/blue_team_ai/            Zeek parsing, lab research model, verification, SOC
src/red_team_ai/             Offline scenario policy, audit, fixture binding
src/shared/offline_handoff.py Read-only Red/Blue evidence join
scripts/                     Dataset, Zeek, PCAP, preflight and research CLIs
tests/                       Synthetic regression and contract tests
docs/                        Scientific limits, runbooks and architecture
PROGRESS.md / ROADMAP.md     Evidence-based progress and next steps
```

## Minh chứng benchmark AI và chuẩn bị bảo vệ

- **Metrics thực nghiệm:** [reports/official_baseline_metrics.json](reports/official_baseline_metrics.json), sinh từ workflow huấn luyện toàn bộ trên GitHub Actions (không phải số giả).
- **Mô hình Random Forest:** Attack Precision 84,11%; Recall 98,09%; F1 90,57%. Tập test 82.332 flow. Đây là baseline ban đầu, còn 8.400 false positives, cần tối ưu.
- **Tài liệu vấn đáp:** [docs/DEFENSE_GUIDE.md](docs/DEFENSE_GUIDE.md).
- **Tải model dùng cho demo:** vào [Actions → Official UNSW-NB15 benchmark](https://github.com/tbao4151/DA_CNTT/actions/workflows/benchmark.yml), mở lần chạy thành công và tải artifact `da005-unsw-random-forest`. Giải nén các file `unsw_binary_rf.joblib` và `metrics.json` vào thư mục `artifacts/` của project. Chỉ tải artifact do workflow tin cậy của repository tạo.
- Nếu artifact quá hạn 7 ngày, chạy `python scripts/train_siem.py` trên máy để tạo lại model.
- Dashboard có thể hiển thị benchmark từ file report GitHub ngay cả khi chưa có model; **chức năng dự đoán và cảnh báo chỉ hoạt động khi có model thực sự**.

**Nhập CSV kiểm soát:** Chế độ tải CSV chỉ đọc tối đa 10.000 flow trong bản xem trước và giới hạn tệp 15 MiB. Parser kiểm tra header CSV gốc trước khi pandas tự đổi tên cột trùng (`proto,proto` thành `proto,proto.1`), từ chối cột rỗng, tệp rỗng và byte UTF-8 không hợp lệ ở bất kỳ vị trí nào trong tệp (có hỗ trợ BOM, kể cả khi lỗi nằm sau phần preview). Sau đó hệ thống tiếp tục kiểm tra các cột network flow bắt buộc. Đây là biện pháp giảm lỗi nhập liệu cho prototype, không phải sandbox bảo mật cho dữ liệu không tin cậy. Parser còn kiểm tra **số trường trên mọi dòng của toàn bộ tệp tải lên (tối đa 15 MiB)** (có xử lý dấu phẩy trong trường được đặt trong ngoặc kép), từ chối dòng thiếu/thừa trường hoặc dấu nháy CSV không đóng. Điều này tránh việc pandas âm thầm dịch cột hoặc suy diễn cột đầu thành index, dẫn đến suy luận AI sai. Tất cả dòng dữ liệu (kể cả ngoài preview) được kiểm tra số trường và dấu nháy CSV; **chỉ tối đa 10.000 dòng đầu được nạp vào DataFrame** để hiển thị và suy luận. Kiểm tra toàn tệp giới hạn 15 MiB có thể tăng thời gian nhập với tệp lớn. Các dòng trống vật lý được bỏ qua khi đếm số bản ghi preview để khớp với cách pandas đọc CSV; dòng có trường rỗng được trích dẫn (`""`) vẫn là bản ghi cần kiểm tra.

**Xuất CSV an toàn:** Kết quả threat hunting được xử lý để chuỗi bắt đầu bằng ký tự công thức không tự thực thi khi mở bằng ứng dụng bảng tính. Giá trị text nguy hiểm được thêm dấu nháy đơn, vì vậy CSV xuất phục vụ xem và không phải bản sao nguyên trạng của dữ liệu gốc.

## Bộ lọc Threat hunting đa chiều

Tab **Threat hunting** lọc theo giao thức (`proto`), dịch vụ (`service`), trạng thái kết nối (`state`), và — khi có mô hình AI thật — chỉ các flow AI dự đoán Attack hoặc xác suất Attack tối thiểu. Chọn nhiều giá trị trong cùng một bộ lọc nghĩa là **OR**; các nhóm lọc kết hợp theo **AND**. Bảng kết quả và CSV xuất chỉ chứa những dòng đã lọc. Số dòng hiển thị được tính trên **mẫu đang tải** (tối đa 10.000 dòng qua thanh trượt), không phải toàn bộ tập test. Không có model vẫn lọc được theo thuộc tính network flow, không giả lập dự đoán.

## Phân tích ngưỡng ngay trên dashboard

Tab **AI & đánh giá** có bảng và biểu đồ Precision, Recall, False Positive Rate theo ngưỡng khi có mô hình và nhãn ground truth 0/1. Đây là **phân tích trên mẫu đang tải** (mặc định là những dòng đầu của test), không phải kết quả chính thức trên toàn bộ test và không dùng để chọn ngưỡng triển khai. CSV không có nhãn chỉ hiển thị số lượng cảnh báo theo ngưỡng. Xem [docs/THRESHOLD_EVALUATION.md](docs/THRESHOLD_EVALUATION.md).

## Chọn ngưỡng trên tập validation

Để nghiên cứu giảm False Positive mà không tối ưu trên tập test chính thức, chạy `python scripts/select_validation_threshold.py`. Script chỉ đọc tập train, tách train/validation có phân tầng, tìm ngưỡng giảm cảnh báo nhầm với ràng buộc Recall tối thiểu 95%. Kết quả được lưu cục bộ trong `artifacts/validation_threshold.json`; không tự áp dụng vào dashboard hoặc thay đổi benchmark. Để chạy thí nghiệm trên GitHub, vào **Actions → Validation-only alert threshold experiment → Run workflow**. Workflow xác minh checksum, huấn luyện trên phần train của training split, kiểm tra JSON và cung cấp artifact `da005-validation-threshold` (lưu 14 ngày); không ghi kết quả lên repository và không thay đổi báo cáo official test. Xem [docs/VALIDATION_THRESHOLD.md](docs/VALIDATION_THRESHOLD.md).

Đã kiểm chứng trên validation thật: ứng viên ngưỡng **0,55** (Attack Recall 95,78%, 567 false positives trên 35.069 flow validation) từ [GitHub Actions #40366465257](https://github.com/tbao4151/DA_CNTT/actions/runs/40366465257). Kết quả **không được so sánh trực tiếp** với baseline test 0,50 vì khác mô hình/tập dữ liệu. Workflow `locked-threshold-test.yml` đánh giá ngưỡng đã khóa 0,55 và baseline 0,50 trên **cùng** full-training model và official test; không tự chọn lại ngưỡng dựa trên test. Workflow đã chạy thành công tại [Actions #40373007093](https://github.com/tbao4151/DA_CNTT/actions/runs/40373007093). Trên **82.332 flow official test**, ngưỡng 0,55 giảm false positives từ **8.400 xuống 7.135** (giảm 1.265, khoảng 15,1%) nhưng false negatives tăng từ **865 lên 1.207** (tăng 342); Attack Recall giảm từ **98,09% xuống 97,34%**, F1 tăng từ **90,57% lên 91,36%**. Đây là trade-off có đo đạc, không phải cải thiện đồng thời mọi chỉ số. Báo cáo lưu tại `reports/official_locked_threshold_comparison.json`. Chưa tự động áp ngưỡng 0,55 vào dashboard. Tab **AI & đánh giá** nay có bảng so sánh **official test 0,50 vs 0,55** đọc từ báo cáo lưu trong repository, hiển thị TP/FP/TN/FN, Precision/Recall/F1 và trade-off ngay cả khi chưa tải model. Bộ kiểm tra dữ liệu báo cáo từ chối số liệu thiếu hoặc mâu thuẫn; bảng này tách biệt hoàn toàn với biểu đồ chẩn đoán trên mẫu đang xem.


## Giải thích mô hình (global explainability)

Khi máy có mô hình Random Forest đã huấn luyện, tab **AI & đánh giá** hiển thị 12 đặc trưng network flow có MDI (Gini importance) cao nhất, gộp các chiều one-hot về tên cột nguồn; có bảng tất cả đặc trưng và xuất CSV an toàn. Đây là **mức quan trọng toàn cục**, không phải giải thích cho từng cảnh báo, và có thể thiên lệch với biến nhiều giá trị. Không có mô hình sẽ không hiển thị kết quả giả. Xem [docs/EXPLAINABILITY.md](docs/EXPLAINABILITY.md). Để tạo bảng xếp hạng **thực nghiệm** từ full-training UNSW, chạy `python scripts/train_siem.py` rồi `python scripts/report_feature_importance.py`; xuất `artifacts/official_feature_importance.json` gồm 42 đặc trưng, checksum dataset và model. Có workflow **Official UNSW-NB15 global AI explainability** trên GitHub Actions để kiểm chứng; chỉ dùng bảng ranking sau khi run thành công. **Đã xác minh:** [Actions #40377900643](https://github.com/tbao4151/DA_CNTT/actions/runs/40377900643) chạy thành công; báo cáo đủ 42 cột lưu tại [reports/official_global_feature_importance.json](reports/official_global_feature_importance.json). Top 3 MDI của Random Forest: `sttl` 10,32%, `ct_state_ttl` 6,86%, `rate` 5,31%. Đây không phải giải thích nhân quả hoặc cho từng flow.

## Kiểm thử giao diện bằng trình duyệt Windows (opt-in)

Workflow [Official-model dashboard integration smoke](.github/workflows/official-model-smoke.yml) có thêm bài kiểm thử Playwright Chromium trên **Windows**, sau khi xác minh checksum và huấn luyện từ tập train chính thức. Bài kiểm thử mở Streamlit qua **localhost** trong thư mục tạm, dùng 2.500 dòng đầu official test **chỉ để suy luận**, tạo SOC case bằng trình duyệt và tải/xác minh JSON. Không dùng mô hình không tin cậy, không ghi vào SQLite thực tế, không triển khai công khai.

Bài kiểm thử tại `tests/test_browser_soc_e2e.py` chỉ chạy khi `DA005_BROWSER_SOC_E2E=1` trong workflow cài Playwright/Chromium. `pytest` thông thường bỏ qua bài kiểm thử này. **Đã xác minh trên Windows Chromium:** [PR #25](https://github.com/tbao4151/DA_CNTT/pull/25), [GitHub Actions run 40442408258](https://github.com/tbao4151/DA_CNTT/actions/runs/40442408258) thành công cho cả Windows browser E2E và AppTest Windows/Ubuntu. Đây là kiểm thử đường đi AI → cảnh báo → tạo case → tải JSON; chưa xác minh mọi trường hợp biên hoặc trải nghiệm thủ công trên máy người dùng.

Bài kiểm thử Chromium được mở rộng để thay đổi trạng thái SOC từ `New` sang `Investigating`, lưu ghi chú, tải lại trang và kiểm tra JSON xuất sau cập nhật (cả trạng thái, sự kiện audit trail và bằng chứng gốc không đổi). **Đã kiểm chứng** trong [PR #26](https://github.com/tbao4151/DA_CNTT/pull/26), [GitHub Actions run 40443155381](https://github.com/tbao4151/DA_CNTT/actions/runs/40443155381): Chromium E2E Windows thành công với mô hình UNSW-NB15 huấn luyện chính thức. Vẫn chưa thay thế việc kiểm thử thủ công và bao phủ trường hợp biên.

## Kiểm thử

Bộ kiểm thử còn có `tests/test_soc_integration.py`: huấn luyện mô hình nhỏ trên dữ liệu **tổng hợp** để xác minh luồng dự đoán AI → tạo SOC case → lưu bằng chứng → cập nhật và truy xuất audit trail. Đây là integration regression test, không phải benchmark UNSW-NB15 hay kiểm thử giao diện Windows.

`tests/test_app_model_integration.py` chạy **Streamlit AppTest với mô hình Random Forest thật được huấn luyện trên dữ liệu tổng hợp**, dùng bản sao ứng dụng trong thư mục tạm để kiểm tra AI alert → tạo SOC case → xuất JSON mà không ghi vào cơ sở dữ liệu thực. Đây là kiểm thử giao diện không trình duyệt trên CI, **không** phải E2E Windows hoặc benchmark UNSW-NB15.

**Kiểm thử tích hợp với mô hình UNSW-NB15 chính thức:** Workflow [Official-model dashboard integration smoke](https://github.com/tbao4151/DA_CNTT/actions/workflows/official-model-smoke.yml) xác minh SHA-256 của dataset, huấn luyện mô hình trên official train rồi chạy `tests/test_official_model_app.py` với 2.500 dòng đầu official test để kiểm tra dự đoán → cảnh báo → tạo SOC case → xuất JSON trong thư mục tạm. [Run #40435254982](https://github.com/tbao4151/DA_CNTT/actions/runs/40435254982) đã thành công (1 test passed). Có thể kích hoạt lại bằng **Actions → Official-model dashboard integration smoke → Run workflow**. Workflow chạy ma trận **Ubuntu và Windows** (Python 3.11), mỗi runner tự xác minh checksum, huấn luyện mô hình và chạy kiểm thử headless. Run #40435254982 chỉ xác nhận **Linux**; [run #40440966634](https://github.com/tbao4151/DA_CNTT/actions/runs/40440966634) trên PR và [run #40441303872](https://github.com/tbao4151/DA_CNTT/actions/runs/40441303872) sau merge đã **thành công trên cả Ubuntu và Windows**. AppTest không mở trình duyệt, nên **không thay thế kiểm thử giao diện bằng trình duyệt trên Windows** và không tạo benchmark AI mới.


```powershell
python -m pytest -q tests

# Bao gồm smoke test Streamlit không cần trình duyệt (AppTest).
# Chưa thay thế kiểm thử thủ công với model trên Windows.
```

## Dữ liệu và trích dẫn

- UNSW-NB15 official description: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- Bản train/test: 175.341 và 82.332 bản ghi, gồm nhãn Normal/Attack cùng 9 nhóm tấn công.
- Nguồn tải và SHA-256 của bản sao được ghi tại `data/raw/unsw_nb15/metadata.json`.
- Moustafa, N. & Slay, J. (2015). *UNSW-NB15: A comprehensive data set for network intrusion detection systems*. MilCIS.

Đánh giá bằng Attack Precision/Recall/F1, macro-F1, confusion matrix và average precision; accuracy một mình không đủ. Đây là đánh giá trên dataset nghiên cứu, không suy rộng thành hiệu suất production.

## Trạng thái

Xem **[PROGRESS.md](PROGRESS.md)** (đã làm, đã kiểm chứng) và **[ROADMAP.md](ROADMAP.md)** (chưa làm). Tài liệu này không tuyên bố có kết quả huấn luyện hay kiểm thử đã hoàn thành nếu chưa có bằng chứng.


## Minh chứng thực nghiệm trên máy cá nhân (chưa được nhóm xác nhận đã chạy)

Để tránh nhầm lẫn giữa kết quả GitHub Actions và thao tác thật trên Windows của nhóm, hãy làm theo [docs/LOCAL_EXPERIMENT.md](docs/LOCAL_EXPERIMENT.md). Sau khi huấn luyện model **do chính bạn tạo** trên máy cục bộ, chạy:

~~~powershell
.\.venv\Scripts\python.exe scripts/verify_local_run.py
~~~

Lệnh chỉ **đọc** train/test, model và metrics cục bộ, xác minh SHA-256 của bộ UNSW-NB15, tính lại confusion matrix và các chỉ số AI trên official test, rồi lưu bằng chứng vào artifacts/local_verification.json (đã gitignore). Nếu kiểm tra thất bại, không ghi báo cáo thành công mới. Chỉ tải model joblib do bạn tạo hoặc tin cậy; không tải pickle không rõ nguồn. Báo cáo JSON **không** chứng minh người dùng đã thao tác thủ công hoặc thực hiện thí nghiệm độc lập. Chưa có kết quả thực nghiệm Windows cá nhân nào được xác nhận chỉ bằng việc bổ sung công cụ này.

**Tệp CSV chứa byte NUL (`0x00`) bị từ chối toàn bộ**, kể cả khi byte đó nằm ngoài số dòng đang xem trước. Lý do: bộ đọc CSV của pandas có thể âm thầm cắt phần giá trị sau byte NUL, làm sai đặc trưng network flow trước khi AI suy luận. Kiểm tra này không thay thế việc kiểm tra chất lượng dữ liệu, bảo mật upload hoặc kiểm thử trên máy Windows của nhóm.

## Cyber Lab Mode — Blue Team offline preview (PR CI đã kiểm chứng)

Ngoài Dataset Mode ở `app.py`, Streamlit tự phát hiện trang **Cyber Lab** trong thư mục `pages/` khi chạy `streamlit run app.py`. Trang này cho phép tải tệp Zeek ASCII `conn.log` do nhóm sở hữu và đọc ngoại tuyến (tối đa 15 MiB, 10.000 flow, bảng xem trước 500 flow). Giao diện hiển thị số flow, IP nguồn/đích duy nhất, phân bố giao thức, khoảng thời gian **theo timestamp Zeek** và SHA-256 nguồn. Không thu thập live, không chạy tấn công, không gọi Random Forest UNSW, không tạo alert hoặc SOC Case.

Tệp Zeek có thể chứa IP/metadata nhạy cảm: chỉ chạy Streamlit trên máy tin cậy và không tải log thật lên GitHub công khai. Tính năng đã qua PR CI với dữ liệu synthetic; chưa kiểm chứng trên Windows/VMware của nhóm. Xem `docs/CYBER_LAB_ARCHITECTURE.md` để phân biệt mức độ đã làm với mục tiêu tương lai.


## Cyber Lab — private held-out Zeek prediction trace (research only)

The offline Zeek experiment now supports an **optional private per-flow test prediction trace**
for analyst review, separate from the existing aggregate report and from Dataset Mode.
After preparing an independently annotated, host-disjoint manifest in an authorized
VMware Host-only lab, run:

~~~powershell
py -3.12 scripts/evaluate_zeek_lab.py --manifest "C:/DA005-private/zeek-experiment/manifest.json" --cidr "192.168.56.0/24" --trace-output "C:/DA005-private/zeek-experiment/private-heldout-trace.json"
~~~

Use the **actual** lab CIDR. The trace contains source SHA-256, Zeek UID, predicted
Attack probability, validation-selected verdict, operator-supplied test label and
TP/FP/TN/FN outcome. It must remain **outside the Git repository**, never be
uploaded publicly, and must not be used to tune against the held-out test.
This is **not live detection, a deployed Zeek model or an automated SOC alert**.
See `docs/ZEEK_OFFLINE_EXPERIMENT.md` for protocol and privacy limits.

## Cyber Lab: đối chiếu dự đoán AI nghiên cứu ngoại tuyến (PR #75)

Trang **Cyber Lab · Blue Team** có thể nạp thêm JSON private từ `scripts/evaluate_zeek_lab.py --trace-output` cùng một tệp `conn.log` gốc của tập held-out test. Giao diện kiểm tra SHA-256, UID, ngưỡng và tính nhất quán của trace rồi hiển thị tối đa 500 ứng viên Attack **chỉ đọc**; không hiển thị nhãn gán, không tự tạo case/alert, không tải model hoặc kết nối mạng. Đây là kết quả nghiên cứu ngoại tuyến do người vận hành cung cấp, **không xác thực nguồn gốc mô hình hoặc nhãn thực**, và không phải phát hiện trực tiếp. Xem `docs/ZEEK_OFFLINE_EXPERIMENT.md` để thực hiện trên Windows và giữ dữ liệu riêng tư ngoài GitHub.


## Cyber Lab — private research model export (offline only)

After collecting **authorized** VMware Host-only Zeek captures, documenting
independent labels and pre-registering host-disjoint splits, a separate CLI
can export a **data-only JSON** Zeek Logistic Regression research model:

```powershell
py -3.12 scripts/export_zeek_model.py --manifest "C:/DA005-private/zeek-experiment/manifest.json" --cidr "192.168.56.0/24" --output "C:/DA005-private/zeek-experiment/zeek-research-model.json"
```

Use the **actual verified** Host-only CIDR, not the example. TRAIN fits the
model, VALIDATION selects the threshold, and TEST is **not scored** during
export. No pickle, model file loader, new-log inference CLI, automatic SOC
alert, network traffic or genuine detection claim is included. Record the
printed artifact SHA-256 separately; a hash does not authenticate its author
or independently verify labels. See [private Zeek model export](docs/ZEEK_PRIVATE_MODEL_EXPORT.md).


## Cyber Lab — suy luận ngoại tuyến trên Zeek log MỚI (nghiên cứu)

Có công cụ `scripts/score_zeek_new_log.py` sử dụng mô hình Zeek JSON đã được kiểm tra với SHA-256 **ghi độc lập** để chấm điểm một `conn.log` mới trong phạm vi CIDR Host-only khai báo. Dữ liệu đầu vào/đầu ra ở thư mục riêng ngoài Git; công cụ không đọc nhãn, không ghi SOC case, không tạo alert vận hành và không phát lưu lượng mạng. Không sử dụng lại tập TRAIN/VALIDATION/TEST để gọi là dữ liệu mới. Xem [hướng dẫn và giới hạn khoa học](docs/ZEEK_NEW_LOG_OFFLINE_INFERENCE.md). Kiểm thử synthetic/CI không chứng minh khả năng phát hiện tấn công trong VMware thực tế.


### Cyber Lab: manual review of a NEW Zeek research candidate

For a **separately SHA-256-pinned new capture and model**, use
[`docs/ZEEK_NEW_LOG_MANUAL_SOC_TRIAGE.md`](docs/ZEEK_NEW_LOG_MANUAL_SOC_TRIAGE.md)
to list candidates without writes, then explicitly create/reuse one private
`Unclassified` SOC research case after independent operator review. This is
**offline-only**, not an operational AI alert or verified attack. Genuine
Windows/VMware Host-only evidence remains a separate requirement.


## Blue Team: xem xét NEW-log Zeek bằng giao diện cục bộ

Trang Streamlit **New Log Review** (`pages/3_New_Log_Review.py`) cho phép nạp `conn.log` mới và JSON dự đoán, nhập đường dẫn model Zeek riêng tư, SHA-256 được ghi độc lập và CIDR Host-only được phép. Hệ thống tính lại toàn bộ dự đoán từ model/log gốc và chỉ hiển thị ứng viên nghiên cứu trong 500 dòng đầu. Trang **không** tự tạo SOC case, không phát alert và không chạy kiểm thử mạng. Đây không phải bằng chứng phát hiện tấn công thực tế.

Trước khi xem kết quả, chạy kiểm tra phân vùng TRAIN/VALIDATION/TEST bằng CLI độc lập. Hướng dẫn và giới hạn Windows: [docs/ZEEK_NEW_LOG_BLUE_TEAM_UI.md](docs/ZEEK_NEW_LOG_BLUE_TEAM_UI.md). Chức năng tạo hồ sơ `Unclassified` có xác nhận thủ công vẫn nằm ở [docs/ZEEK_NEW_LOG_MANUAL_SOC_TRIAGE.md](docs/ZEEK_NEW_LOG_MANUAL_SOC_TRIAGE.md).


## Cyber Lab — đọc hồ sơ SOC Zeek riêng tư (chỉ đọc)

Trang **New Log Review** có mục đọc hồ sơ Zeek `Unclassified` từ SQLite riêng
ngoài Git: danh sách giới hạn, bằng chứng flow, UID/SHA-256 nguồn, audit history
và tải JSON snapshot cục bộ. Không cần nạp lại model/log để đọc hồ sơ đã lưu;
không tạo case, sửa trạng thái, xác nhận tấn công hoặc phát lưu lượng. Xem
[quy trình Windows và giới hạn](docs/ZEEK_NEW_LOG_BLUE_TEAM_UI.md).
Kết quả CI synthetic không thay thế thí nghiệm VMware Host-only của nhóm.

### Offline integrity check for private Windows host preflight

After collecting the read-only host network snapshot, separately record the
inventory SHA-256 in a private notebook, then run
`scripts/verify_windows_host_network.py --report <private-host-network-preflight.json> --expected-report-sha256 <independent-sha256>`.
See [Windows host preflight instructions](docs/WINDOWS_HOST_NETWORK_PREFLIGHT.md).
This verifies only original file integrity, **not** VMware isolation, attack
detection, or student-laptop acceptance. Do not commit private host outputs.


### Optional declared-partition check during private Zeek scoring

`scripts/score_zeek_new_log.py` accepts paired `--manifest` and
`--expected-manifest-sha256` options to revalidate pinned
TRAIN/VALIDATION/TEST sources, label-file hashes and normalized flow
identity **before** writing a new-log research prediction report. The
declared manifest must contain `labels_sha256` for every capture. This is
an optional fail-closed screen against the *declared* partitions, not proof
of independent capture history or real-world attack detection; the JSON
prediction schema and offline-only semantics are unchanged. See
[the scoring instructions](docs/ZEEK_NEW_LOG_OFFLINE_INFERENCE.md).


## Cyber Lab — Windows guest network snapshot (offline, research only)

A Windows **guest-side** read-only NIC/IPv4/IPv6/default-route/DNS snapshot collector and SHA-256-pinned offline checker complement the host adapter preflight. Both require independent VMware Virtual Network Editor inspection and written authorization; neither establishes physical Host-only isolation or enables Red Team traffic. See [docs/WINDOWS_GUEST_NETWORK_PREFLIGHT.md](docs/WINDOWS_GUEST_NETWORK_PREFLIGHT.md). The synthetic regression is not a student laptop experiment.


Cyber Lab có thêm công cụ **đối chiếu cấu hình host/guest ngoại tuyến**: `scripts/check_paired_network_preflight.py` (hướng dẫn tại [WINDOWS_PAIRED_NETWORK_PREFLIGHT.md](docs/WINDOWS_PAIRED_NETWORK_PREFLIGHT.md)). Công cụ chỉ đối chiếu hai snapshot SHA-256 đã khai báo, không xác nhận cô lập VMware, không phát lưu lượng và không tạo cảnh báo tấn công.


## Chuẩn bị demo VMware thật trên Windows 11

Phân biệt rõ hai chế độ:

- **/automated-lab**: phát lại sự kiện **synthetic**, không truy cập VMware và không chứng minh đã phát hiện tấn công thật.
- **/vmware-progress**: đọc JSONL tiến độ và biên nhận Red từ một phiên chạy bằng lệnh trên Windows; hỗ trợ theo dõi tệp và nhập đồng thời hai tệp. Giao diện không thực thi SSH, Zeek hay tấn công.

Thực hiện [quy trình profile SHA-256, Blue model và host adapter v2](docs/VMWARE_PINNED_ONE_COMMAND_SESSION.md) trước, dùng đúng tên VMnet thực tế thay vì các ví dụ VMnet1/VMnet2 trong tài liệu. Kiểm tra VMware Virtual Network Editor, từng NIC guest, IPv4/IPv6, routes, SSH host key, Zeek interface và quyền thử nghiệm bằng chứng độc lập. Tùy chọn `--require-blue-research` từ chối phiên thiếu mô hình Blue tương thích thay vì âm thầm bỏ qua.

Tham khảo [bằng chứng vật lý VMware](docs/FIRST_VMWARE_HOSTONLY_EVIDENCE_SESSION.md) và [quy trình huấn luyện mô hình Zeek riêng](docs/ZEEK_PRIVATE_MODEL_EXPORT.md) khi đã có PCAP, conn.log và nhãn được xác minh. Kiểm thử CI offline không phải bằng chứng VMware hay độ chính xác phát hiện thực tế; không đăng bằng chứng riêng tư lên GitHub.

## Giao diện SOC Next.js + FastAPI (`/api/v1`)

Ngoài giao diện Streamlit gốc, nhánh này cung cấp kiến trúc frontend hiện đại **Next.js (App Router, TypeScript, Tailwind CSS) + FastAPI (`/api/v1`)** bọc trực tiếp các module nghiệp vụ Python trong `src/siem_ai/`, `src/blue_team_ai/`, `src/red_team_ai/` và `scripts/triage_zeek_new_log.py`.

### Khởi chạy nhanh trên Windows (PowerShell)

1. Cài dependencies Python (nếu chưa cài FastAPI/Uvicorn):
   ```powershell
   E:\DA_CNTT\.venv\Scripts\python.exe -m pip install -r requirements-app.txt
   ```
2. Mở terminal 1 để chạy **FastAPI backend** (`http://127.0.0.1:8000`):
   ```powershell
   .\start_backend.ps1
   ```
3. Mở terminal 2 để chạy **Next.js frontend** (`http://127.0.0.1:3000`):
   ```powershell
   .\start_frontend.ps1
   ```
4. Truy cập trình duyệt tại `http://127.0.0.1:3000` (các route: `/`, `/cyber-lab`, `/red-team-lab`, `/new-log-review`).

Tài liệu kiến trúc, đối chiếu tính năng, kịch bản demo và kết quả kiểm thử trình duyệt nằm trong:
- [docs/frontend-migration/ARCHITECTURE.md](docs/frontend-migration/ARCHITECTURE.md)
- [docs/frontend-migration/FEATURE_PARITY_MATRIX.md](docs/frontend-migration/FEATURE_PARITY_MATRIX.md)
- [docs/frontend-migration/VISUAL_QA.md](docs/frontend-migration/VISUAL_QA.md)
- [docs/frontend-migration/DEMO_SCRIPT.md](docs/frontend-migration/DEMO_SCRIPT.md)

### Fallback / Rollback về Streamlit

Giao diện Streamlit (`app.py` và `pages/*.py`) vẫn được giữ nguyên toàn vẹn. Khi cần quay lại Streamlit dự phòng:
```powershell
streamlit run app.py
```
