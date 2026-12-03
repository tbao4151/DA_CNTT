# DA005 V11 · Corpus Zeek và thiết kế benchmark

## V11-1 · Dữ liệu

DA005-IoT23-V11.1 gồm 12 capture. Đọc các dòng hoàn chỉnh từ đầu mỗi log theo ngân sách byte cố định. Các capture, split và địa chỉ thiết bị do tác giả công bố được khóa trước khi đọc flow. Capture 8-1, 34-1 và 42-1 đã dùng trong nghiên cứu cũ được đưa vào TRAIN. TEST gồm capture 48-1 và Malware 7-1. Capture Malware 7-1 khác Honeypot 7-1/Somfy từng dùng trước đây. Nguồn là bộ IoT-23 v1.0.0 của Garcia, Parmisano và Erquiaga (2020), giấy phép CC BY 4.0. [Nguồn CTU](https://www.stratosphereips.org/datasets-iot23) · [Giấy phép và DOI](https://zenodo.org/records/4743746)

| Nhóm nhãn của corpus | TRAIN | VALIDATION | TEST |
|---|---:|---:|---:|
| Normal | 67.792 | 2.881 | 101 |
| Port Scan | 50.958 | 17.172 | 16.703 |
| DoS/DDoS | 53.961 | 0 | 0 |
| C&C | 15.081 | 36 | 30 |
| Other Attack | 1.241 | 16.952 | 18.893 |
| Malicious File Download | 3 | 0 | 0 |
| **Tổng** | **189.036** | **37.041** | **35.727** |

261.804 dòng hoàn chỉnh trước và sau làm sạch. Tỷ số lớp lớn nhất trên lớp nhỏ nhất có support trong TRAIN là 22.597,3. Pipeline đối chiếu schema 23 cột, tách 21 cột Zeek khỏi hai nhãn tác giả, giữ giá trị thiếu và kiểm tra feature bằng parser và extractor hiện hành. Các nhóm trùng UID hoặc khóa thời gian UTC và 5-tuple trong capture bị loại toàn nhóm. Lần chạy này có 0 nhóm trùng. Trùng khóa giữa các capture sẽ dừng quá trình tạo corpus. Chia dữ liệu theo capture và địa chỉ thiết bị được khai báo. Số địa chỉ originator khác dùng chung giữa TRAIN/VALIDATION, TRAIN/TEST và VALIDATION/TEST lần lượt là 1, 2 và 1. Danh tính thiết bị vật lý chưa xác minh.

Mỗi capture có log sạch và bảng annotation riêng, giữ thứ tự dòng. Mỗi SHA-256 nguồn ghim đúng đoạn byte đã tải. Với log cắt theo byte, chỉ hash đoạn đầu, phần dòng cuối chưa hoàn chỉnh được đếm theo byte và bỏ. Tập này có thiên lệch đầu capture. Bản gốc tại CTU có thể thay đổi. Đường dẫn log của capture 43-1 nằm dưới `labeled/`. Manifest lưu kích thước nguồn, số byte lấy, hash README của tác giả, số dòng, giá trị thiếu, nhãn nguyên gốc, phân bố và hash từng đầu ra. Log và annotation nằm ngoài Git. [Thiết kế chia tập](../reports/v11_iot23_design.json) · [Manifest và kiểm kê](../reports/v11_iot23_manifest.json)

Nhãn `PartOfAHorizontalPortScan` ánh xạ sang Port Scan, `DDoS` sang DoS/DDoS, `C&C` và `C&C-HeartBeat` sang C&C, `FileDownload` đơn sang Malicious File Download. Nhãn chung Attack, Okiru và nhãn tổ hợp được giữ trong Other Attack. Đây là nhóm không đồng nhất. Chi tiết nguyên gốc vẫn tra được trong annotation. Unknown là kết quả từ chối gán nhóm tại inference.

## V11-2 · Protocol trước đánh giá

- So sánh Logistic Regression, Random Forest và Histogram Gradient Boosting trên schema 1 (9 feature) và schema 2 (13 feature, cửa sổ nhân quả). Reset lịch sử tại biên capture, giữ thứ tự log. Fit preprocessing trên TRAIN. Định trước gộp mọi lớp tấn công có dưới 25 mẫu TRAIN vào Other Attack khi fit và tính metric theo taxonomy mô hình.
- Mỗi cặp thuật toán và schema có ba phương án. A học nhị phân, B học trực tiếp các lớp, C học detector rồi phân loại trên các flow TRAIN có nhãn tấn công. Cùng một detector nhị phân trong A và C. Không dùng địa chỉ, UID, timestamp, split hay nhãn làm feature.
- Trên VALIDATION chọn nhiệt độ trong {0,5; 1; 2; 4} theo log loss, ngưỡng detector trong {0,15; 0,4; 0,5; 0,7}, và ngưỡng nhận nhóm khi phát hiện trong {0,5; 0,7; 0,85}. Điểm detector B bằng tổng score các lớp tấn công. Khi detector vượt ngưỡng, nhóm tốt nhất phải đủ điểm có điều kiện mới được nhận. Unknown vẫn là một phát hiện dương.
- A tối đa macro F1 nhị phân. B và C tối đa macro F1 trên lớp có ground truth ở VALIDATION, tính cả lỗi do từ chối. Khi hòa, ưu tiên FPR thấp, sau đó coverage cao, rồi phương án đầu tiên theo thứ tự duyệt. Chọn đại diện của A, B, C và ghim artifact cùng tham số trước khi mở flow TEST. Chọn ứng viên đa lớp giữa B và C theo cùng quy tắc trên VALIDATION.
- Trên TEST giữ cố định mô hình, báo kết quả của ba đại diện cùng hai baseline v1/v2 trên đúng các flow. Báo riêng theo capture, support, độ tin cậy theo bin, AP, FPR, recall, độ trễ và throughput. Đo tốc độ phần dự đoán trên feature đã trích. Không dùng TEST để sửa lựa chọn. Chỉ có hai capture TEST, 101 flow Normal, 30 C&C và một số lớp vắng mặt. Hiệu năng VMware độc lập cần dữ liệu G6.

## V11-2 · Kết quả TEST đã khóa

Đã chọn ba đại diện tại commit `84930dd` trước suy luận TEST. Cả ba artifact nạp lại từ skops qua SHA-256 và danh sách kiểu cho phép. Confusion matrix và Brier trên VALIDATION khớp sau khi nạp. A là Logistic Regression flow-only, B là HGB flow-only, C gồm hai Logistic Regression dùng schema causal. RF được thử ở cả hai schema. Nhiệt độ của B là 4, ngưỡng phát hiện 0,40 và điểm tối thiểu nhận nhóm 0,50. Ba đại diện, mọi model đã thử và metrics VALIDATION có trong [lock](../reports/v11_selection_lock.json).

| Phương án | Tác vụ tính macro F1 | Macro F1 | Attack recall | Benign FPR (FP/101) | AP nhị phân |
|---|---|---:|---:|---:|---:|
| Frozen v1 | Nhị phân | 0,3216 | 46,31% | 3/101 | 0,9983 |
| Frozen v2 | Nhị phân | 0,0042 | 0,14% | 1/101 | 0,9892 |
| V11 A | Nhị phân | 0,9600 | 99,96% | 3/101 | 0,99998 |
| V11 B | Đa lớp | 0,1692 | 76,41% | 4/101 | 0,9997 |
| V11 C | Đa lớp | 0,0124 | 2,36% | 1/101 | 0,9941 |

HGB B có accuracy 23,02%, balanced accuracy 36,17% và weighted F1 0,3060. Trong 18.893 Other Attack, 18.868 bị từ chối gán nhóm, 14 bị gọi là Port Scan và 11 đúng nhóm. B nhận đúng 8.118/16.703 Port Scan, 0/30 C&C và 97/101 Normal. Không thể ước lượng recall DoS/DDoS trên TEST vì support bằng 0. Unknown gồm 19.038 flow, coverage gán nhóm hoặc Normal đạt 46,71%. Điểm detector sau hiệu chỉnh có Brier 0,2729 và ECE 0,4997 trên TEST. Nên đọc đầu ra như model score. Độ lệch miền thể hiện ở benign FPR của B trên VALIDATION là 77,02% so với 3,96% trên TEST. Binary A cũng có FPR 76,08% trên VALIDATION. Cả hai số FPR TEST dựa trên 101 flow từ hai capture.

Trên 128 lần dự đoán một dòng đã có feature, trung vị B là 8,48 ms và p95 là 9,52 ms. Chấm theo batch 35.727 flow đạt 141.324 flow/giây. Hai cách đo này dùng kích thước batch khác nhau. Export ngoại tuyến của B có 27.225 ứng viên, 27.044 cụm theo cặp endpoint và phút sự kiện trong capture. Đã đọc lại từng bản ghi để đối chiếu UID, SHA log, nhóm dự đoán, điểm và quyết định. Đây là kết quả theo flow, chưa có event-to-alert latency live hoặc verdict SOC độc lập. [Toàn bộ kết quả, ma trận, calibration và kết quả từng capture](../reports/v11_heldout_evaluation.json)

## V11-3 · Tích hợp opt-in đa lớp và kiểm chứng benign trên VMnet2

Tích hợp mô hình HGB đa lớp (`direct.skops`, `sha256=32255fab...`, `LOCK_SHA256=4fb48997...`) ở chế độ thử nghiệm bắt buộc opt-in (`DA005_ALLOW_EXPERIMENTAL_V11_MODEL=1` và `DA005_MANIFEST_PUBLIC_CORPUS=1`), giữ nguyên bản V10 (`v1` mặc định 0,40; `v2` opt-in 0,15) làm cấu hình ổn định. Các thành phần [v11_inference.py](../src/blue_team_ai/v11_inference.py), `continuous_zeek.py`, `vmware_research.py` và `VMwareMonitor.tsx` kiểm tra danh sách kiểu `skops` cho phép, ghim SHA-256 và xuất nhóm dự đoán kèm độ tin cậy điều kiện trong journal và giao diện SOC.

Trên phiên kỹ thuật lành tính sống trên VMnet2 (`session_status=stopped`), [báo cáo đối chiếu read-only](../reports/v11_benign_monitor.json) xác nhận tính nhất quán giữa browser export (`sha256=65954de2...`), SQLite journal (`sha256=e2217696...`, `PRAGMA integrity_check = PASS`) và kết quả chạy lại mô hình (`offline_replay_max_abs_difference = 0,0`): `1` flow có điểm `0,8417` (`predicted_binary_class = Suspicious`, `predicted_category = Other Attack`, `conditional_category_score = 0,5570`, `unknown = false`), trung vị suy luận `40,1175 ms` (`median_observed_to_issued_ms = 71,386 ms`). Đây là tín hiệu lệch miền trên một kết nối lành tính chưa gắn nhãn độc lập, **không phải** true positive hay bằng chứng phát hiện tấn công trực tiếp; cổng G6 giữ `PENDING_STUDENT_EVIDENCE`.

## V11-4 · Mô phỏng ngoại tuyến có điều phối policy Red Team

Tách riêng luồng mô phỏng ngoại tuyến qua [fixture_service.py](../src/red_team_ai/fixture_service.py) và [simulate_zeek_v11.py](../scripts/simulate_zeek_v11.py) (`mode = offline_in_memory_fixture`, `network_flows_observed = 0`, `ground_truth_status = fixture_only`). Bộ lập kế hoạch Red Team chọn kịch bản vô hại (`baseline_web`, `dns_variation`, `connection_shift`) bằng `ucb1` hoặc `random`, xen kẽ lưu lượng nền `list` trước/sau mỗi lượt mà không đưa tên kịch bản hay nhãn vào `conn.log`.

Đối chiếu read-only hai lần chạy 4 vòng (`12` flow mỗi lần) trong [báo cáo mô phỏng fixture](../reports/v11_fixture_simulation.json) ghi nhận `journal_integrity = PASS`, `export.json` khớp SQLite, `max_batch_online_difference = 0,0`, và toàn bộ `0` lộ nhãn trong `conn.log`. Mô hình HGB đánh dấu `10/12` (`ucb1`) và `11/12` (`random`) flow giao dịch vô hại thành ứng viên `DoS/DDoS`, tiếp tục phản ánh hiện tượng domain shift mạnh giữa IoT-23 và giao dịch HTTP/DNS mô phỏng. Mọi kết quả chỉ là kiểm chứng luồng phần mềm ngoại tuyến.

## V11-6 · Mở rộng corpus 22 capture và nghiên cứu cải thiện mô hình

Nhằm khắc phục việc V11-2 thiếu `DoS/DDoS` trong `VALIDATION`/`TEST`, thiếu `Okiru` trong `TRAIN`, quá ít mẫu `Normal` (`101`) và `C&C` (`30`) trong `TEST` và tỷ lệ cảnh báo giả `77,02%` trên `VALIDATION`, nhóm mở rộng sang [corpus DA005-IoT23-V11.6](../reports/v11_6_iot23_manifest.json) (`395.773` flow trên `22` capture / `14` host chủ thể tách biệt hoàn toàn: `TRAIN 287.767`, `VALIDATION 65.203`, `TEST 42.803`). **Đính chính provenance**: trong 4 capture `TEST` V11-6 (giữ ngoài `TRAIN`/`VALIDATION` V11-6), `honeypot-5-1` (`1.374`) từng là `TEST` ở V3 và `malware-44-1` (`237`) từng là `TRAIN` của `Frozen v1`/`v2` ở V3; chỉ `malware-39-1` (`21.257`) và `malware-49-1` (`19.935`) chưa từng sử dụng trước V11-6, và khóa `selection_lock` được xác nhận bằng mtime/hash thay vì commit riêng trước `evaluate`. Khóa lựa chọn trước `TEST` tại `LOCK_SHA256 = 7e87e01d...` giảm `benign FPR` trên `VALIDATION` xuống `0,62%` (`Macro F1 = 0,4508`).

Trên 4 capture `TEST` V11-6 (`DoS/DDoS` chỉ có `1` mẫu nên không đủ ước lượng), `V11-6 Binary HGB` đạt `Macro F1 = 0,9604` (`Attack Recall 99,99%`, `benign FPR 14,04%`); `V11-6 Two-Stage HGB` đạt `Weighted F1 = 0,9957`, `Macro F1 = 0,4390`, giảm `benign FPR` từ `41,74%` (`V11-2`) xuống `14,04%`, nâng `C&C Recall` từ `10,0%` lên `67,5%` và giảm `Unknown` từ `548` xuống `1`. Tuy nhiên trên 2 tập lành tính VMware (`benign-heldout-03` và `benign-vmnet2-01`), các mô hình IoT-23 không cân chỉnh đích vẫn giữ FP cao (`8/16` và `1/1`), đối lập `Frozen v2` (`0/16` và `0/1`). Phân tích đầy đủ và bảng theo từng capture xem tại [Báo cáo cải thiện mô hình V11-6](DA005_V11_6_MODEL_IMPROVEMENT.md).

## V11-7 · Thích ứng miền vô hại VMware, khóa ablation và mô phỏng hỗn hợp

Bổ sung `29` flow hiệu chuẩn vô hại VMware vào `TRAIN`, khóa trước 48 tổ hợp ứng viên (`v11_7_selection_lock.json`, SHA-256 `16dd9c3b...`) ở commit `edb1c6de` trước khi chạy `evaluate`. Kết quả trên 3 tập vô hại VMware ngoài `TRAIN` giảm báo động giả từ `21/28` (`V11-2`/`V11-6 direct`) và `16/28` (`Frozen v1`) xuống **`0/28`** (`0/16`, `0/1`, `0/11`) cho cả ba mô hình `v11_7_binary`, `v11_7_direct` (winner VALIDATION) và `v11_7_two_stage` (`flow_behavioral_v4`). Vẫn giữ minh bạch giới hạn `DoS/DDoS F1 = 0,0` trên capture `17-1` VALIDATION, giữ nguyên mặc định V10 và `G6 = PENDING_STUDENT_EVIDENCE`. Chi tiết xem [Báo cáo V11-7](DA005_V11_7_DOMAIN_ADAPTATION.md).

## V11-8 · Tích hợp Runtime opt-in, Chrome E2E Live Benign & Phân tích DoS

Hoàn thiện [start_vmware_demo.py](../scripts/start_vmware_demo.py), [launch_local_demo.ps1](../scripts/launch_local_demo.ps1), [VMwareMonitor.tsx](../frontend/src/components/VMwareMonitor.tsx) và kiểm chứng runtime trên cả hai mô hình khóa `V11-7 direct` và `V11-7 two_stage` (bao gồm live VMware benign + Chrome E2E `0/2` FP mỗi mô hình trong kho session riêng, rồi khôi phục V10), đánh giá hỗn hợp 4 luồng A/B/C/D ([v11_8_mixed_traffic_evaluation.json](../reports/v11_8_mixed_traffic_evaluation.json)) và phân tích gốc rễ `DoS/DDoS` `17-1` ([v11_8_dos_root_cause_analysis.json](../reports/v11_8_dos_root_cause_analysis.json)). Chi tiết xem [Báo cáo V11-8](DA005_V11_8_FINAL_INTEGRATION.md).

## V12 · Tích hợp giao diện Web và đóng gói bàn giao

Quy trình đánh giá hỗn hợp trên được đưa trực tiếp lên giao diện web `/automated-lab` ([MixedTrafficLab.tsx](../frontend/src/components/MixedTrafficLab.tsx), [mixed_ai_sessions.py](../src/api/mixed_ai_sessions.py)) để trình diễn tương tác cả hai mô hình `v11_7_direct` và `v11_7_two_stage` cùng `ucb1`/`random` và xác minh SHA-256 trên Chrome ([v12_web_mixed_demo_verification.json](../reports/v12_web_mixed_demo_verification.json)). Dàn ý slide/poster xem tại [DA005_SLIDE_AND_POSTER_OUTLINE_V12.md](DA005_SLIDE_AND_POSTER_OUTLINE_V12.md) và hướng dẫn vận hành tại [DA005_DEMO_RUNBOOK.md](DA005_DEMO_RUNBOOK.md).
