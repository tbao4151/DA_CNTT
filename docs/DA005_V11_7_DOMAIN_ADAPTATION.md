# DA005 V11-7 — Nghiên cứu thích ứng miền VMware, giảm FP ngoại lai và tích hợp thử nghiệm opt-in

## 1. Mục tiêu và quy trình khóa trước kiểm thử (Lock-before-TEST)

V11-7 đánh giá tác động của việc thêm flow VMware lành tính vào TRAIN. Ba hạng mục dưới đây mô tả cách chọn, khóa và kiểm tra mô hình.

1. Đo mức giảm dương tính giả do lệch miền (domain shift) giữa IoT-23 và lưu lượng vô hại thực tế trên VMware Host-only (V11-6 gây 11/16, 1/1 và 9/11 báo động nhầm trên các phiên vô hại VMware).
2. Trên TRAIN/VALIDATION, so sánh bốn schema (`flow_v1`, `flow_behavioral_v4`, `portless_behavioral_v3`, `portless_causal_v3`). Lưới thực nghiệm gồm 16 tổ hợp schema, họ HGB và trọng số hiệu chuẩn (`alpha` bằng 0, 0,05 hoặc 0,15). Mỗi tổ hợp được đánh giá cho ba kiến trúc `binary`, `direct`, `two_stage`, tổng cộng 48 ứng viên. [Lưới và quy trình lựa chọn](../scripts/benchmark_iot23_v11_7.py) · [Tệp khóa 48 ứng viên](../reports/v11_7_selection_lock.json)
3. Hoàn thiện hỗ trợ suy luận opt-in cho cả `direct` và `two_stage` (bao gồm `FLOW_BEHAVIORAL_V4_COLUMNS`) và mô phỏng Red/Blue ngoại tuyến hỗn hợp trên `conn.log` sạch có xen kẽ hành vi tấn công đã khử danh tính.

Toàn bộ bước chọn tham số và khóa artifact thực hiện bởi [benchmark_iot23_v11_7.py](../scripts/benchmark_iot23_v11_7.py) trong commit V11-7b (`edb1c6de75ef965ed5e9534cb9872d31eaa13c0f`, đã đẩy lên GitHub trước khi chạy lệnh `evaluate`):

- Tệp khóa công khai: [v11_7_selection_lock.json](../reports/v11_7_selection_lock.json) (`SHA-256 = 16dd9c3ba27cbda47d4e5f29b66cd110e3a15a6b767d1317c7ffab920391b462`).
- Tập hiệu chuẩn đích đưa vào TRAIN (`target_benign_cal`): 29 flow vô hại trích từ 2 capture hiệu chuẩn miền đích (`benign-cal-01` = 13 flow, `benign-cal-02` = 16 flow); tách biệt khỏi 28 flow vô hại VMware còn lại dùng để kiểm chứng domain shift (`03` = 16, `live_v11` = 1, `prior_sessions_untrained` = 11 gồm `g6-cal-benign` 5, `g6-cal-observed` 4 và `v93-demo` 2).
- Tiêu chí khóa cứng trên VALIDATION: `target_cal_in_train_fpr == 0.0`, `benign_fpr <= 0.01`, tối đa hóa `macro_f1` theo quy trình một bước trên VALIDATION trước khi đụng TEST.
- Kiểm chứng nạp lại từ `.skops` sau khi khóa (`validation_reload_confusion_and_brier`): `PASS` ở sai số `atol=1e-12`.

## 2. Kết quả lựa chọn trên VALIDATION và đại diện được khóa (48 tổ hợp ứng viên)

| Đại diện khóa V11-7 | Lược đồ | Họ mô hình | `alpha` | `T` / `th` / `rej` | VAL Macro F1 | VAL Recall | VAL FPR | VAL Coverage | VAL C&C P/R/F1 | `cal_in_train` FPR | SHA-256 (rút gọn) |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- | ---: | --- |
| `v11_7_binary` | `flow_v1` (9) | `hgb_sqrt` | `0.15` | `[2.0]` / `0.35` / `0.0` | `0.7189` | `0.9035` | `0.0048` | `1.0000` | `-` | `0.0000` | `929f580c122d...` |
| `v11_7_direct` (winner VAL) | `flow_v1` (9) | `hgb_balanced` | `0.05` | `[3.0]` / `0.35` / `0.35` | `0.4313` | `0.9457` | `0.0059` | `0.9307` | `0.0075 / 0.5962 / 0.0149` | `0.0000` | `43e2e867b5c6...` |
| `v11_7_two_stage` | `flow_behavioral_v4` (15) | `hgb_balanced` | `0.15` | `[1.5, 3.0]` / `0.50` / `0.35` | `0.4094` | `0.8613` | `0.0035` | `0.8258` | `0.2500 / 0.2308 / 0.2400` | `0.0000` | `1b7e7e7ddbf7...` |

Ghi chú ablation:

- Khi `alpha = 0.0` (không cân chỉnh miền đích), cả 3 kiến trúc trên `flow_v1` và `flow_behavioral_v4` đều đạt `target_cal_in_train_fpr = 0.3793–0.6552`, khẳng định không thể tự triệt tiêu FP trên lưu lượng VMware nếu thiếu dữ liệu hiệu chuẩn miền đích.
- Các biến thể bỏ cổng (`portless_behavioral_v3`, `portless_causal_v3`) có `benign_fpr` trên VALIDATION từ `0.7550` đến `0.7668`, không đạt ngưỡng khóa đa lớp và không giữ lại làm đại diện triển khai.
- Theo nguyên tắc khóa trước TEST, `v11_7_direct` là đại diện được chọn theo VALIDATION (`0.4313 > 0.4094`); `v11_7_two_stage` được khóa song hành làm đại diện hai tầng để đối chiếu minh bạch, **không** thay đổi lựa chọn ngược lại sau khi đã xem kết quả TEST.

## 3. Đánh giá thích ứng miền vô hại VMware (nguồn [v11_7_heldout_evaluation.json](../reports/v11_7_heldout_evaluation.json))

Các tập vô hại VMware dưới đây đều nằm ngoài TRAIN của V11-7 (`attack_recall_status = PENDING_STUDENT_EVIDENCE` cho đến khi có dữ liệu tấn công thực nghiệm từ học viên):

| Tập vô hại VMware (`support`) | Tình trạng provenance | `frozen_v1` | `frozen_v2` | `v11_2_direct` | `v11_6_binary` | `v11_6_direct` | `v11_6_two_stage` | `v11_7_binary` (`max`) | `v11_7_direct` (`max`) | `v11_7_two_stage` (`max`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `vmware_benign_heldout_03` (`16`) | Exploratory (đã từng quan sát) | `6/16` (`0.3750`) | `0/16` (`0.0`) | `11/16` (`0.6875`) | `8/16` (`0.5`) | `11/16` (`0.6875`) | `8/16` (`0.5`) | **`0/16` (`0.0408`)** | **`0/16` (`0.3317`)** | **`0/16` (`0.1006`)** |
| `vmware_benign_live_v11` (`1`) | Exploratory (đã từng quan sát) | `1/1` (`1.0`) | `0/1` (`0.0`) | `1/1` (`1.0`) | `1/1` (`1.0`) | `1/1` (`1.0`) | `1/1` (`1.0`) | **`0/1` (`0.0209`)** | **`0/1` (`0.0680`)** | **`0/1` (`0.0121`)** |
| `vmware_benign_prior_sessions_untrained` (`11`) | Phiên VMware trước chưa nằm trong TRAIN | `9/11` (`0.8182`) | `0/11` (`0.0`) | `9/11` (`0.8182`) | `9/11` (`0.8182`) | `9/11` (`0.8182`) | `9/11` (`0.8182`) | **`0/11` (`0.1535`)** | **`0/11` (`0.3442`)** | **`0/11` (`0.1305`)** |

Tổng hợp trên cả 3 tập (`28` flow vô hại VMware giữ ngoài TRAIN): cả ba mô hình V11-7 đều giảm báo động giả từ `21/28` (V11-2/V11-6 direct) và `16/28` (Frozen v1) xuống **`0/28` (`0.0000`)**.

## 4. Kết quả đối chứng trên IoT-23 (42.803 flow TEST-all và 41.192 flow chưa dùng ở V3 & V11 TRAIN)

Do `honeypot-5-1` (V3 TEST) và `malware-44-1` (V3 TRAIN) từng xuất hiện trong lịch sử benchmark trước đây, báo cáo V11-7 tách bạch cả **tổng hợp 4 capture TEST V11-6 (42.803 flow)** và **cặp capture chưa từng vào V3 hay V11 TRAIN (`malware-39-1` + `malware-49-1`, 41.192 flow)**.

### 4.1. Tổng hợp 4 capture TEST (`42.803` flow; lưu ý `DoS/DDoS` chỉ có `support = 1` trên toàn TEST)

| Mô hình | Macro F1 | Weighted F1 | Attack Recall | Benign FPR | Coverage | Unknown | C&C P/R/F1 (`support=40`) | Port Scan P/R/F1 (`support=41.096`) | Timing median (`flows/s`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- | ---: |
| `frozen_v1` | `0.3955` | `0.6513` | `0.5103` | `0.1706` | `1.0000` | `0` | `-` | `-` | `-` |
| `frozen_v2` | `0.0366` | `0.0052` | `0.0013` | `0.0532` | `1.0000` | `0` | `-` | `-` | `-` |
| `v11_2_direct` | `0.5194` | `0.9888` | `1.0000` | `0.4174` | `0.9872` | `548` | `1.0000 / 0.1000 / 0.1818` | `0.9998 / 1.0000 / 0.9999` | `-` |
| `v11_6_binary` | `0.9604` | `0.9943` | `0.9999` | `0.1404` | `1.0000` | `0` | `-` | `-` | `-` |
| `v11_6_direct` | `0.3646` | `0.8803` | `1.0000` | `0.2759` | `0.7943` | `8804` | `0.0450 / 0.2500 / 0.0763` | `0.9999 / 0.7906 / 0.8830` | `-` |
| `v11_6_two_stage` | `0.4390` | `0.9957` | `0.9999` | `0.1404` | `1.0000` | `1` | `0.1492 / 0.6750 / 0.2443` | `0.9994 / 1.0000 / 0.9997` | `-` |
| **`v11_7_binary`** | `0.9672` | `0.9953` | `0.9999` | `0.1162` | `1.0000` | `0` | `-` | `-` | `6.645 ms` (`222,213`) |
| **`v11_7_direct`** | `0.3928` | `0.9923` | `1.0000` | `0.2807` | `0.9973` | `114` | `0.0612 / 0.4250 / 0.1069` | `0.9995 / 1.0000 / 0.9998` | `10.680 ms` (`74,200`) |
| **`v11_7_two_stage`** | `0.4881` | `0.9979` | `0.9998` | `0.0557` | `1.0000` | `0` | `0.3729 / 0.5500 / 0.4444` | `0.9998 / 1.0000 / 0.9999` | `15.369 ms` (`59,984`) |

### 4.2. Cặp capture hoàn toàn ngoài TRAIN của V3 & V11 (`malware-39-1` + `malware-49-1`, `41.192` flow) và theo từng capture

- Trên `malware-39-1` + `malware-49-1`:
  - `v11_7_binary`: `Macro F1 = 0.8965`, `Weighted F1 = 0.9994`, `Attack Recall = 0.9999`, `Benign FPR = 0.2941`, `Coverage = 1.0000`.
  - `v11_7_direct`: `Macro F1 = 0.5457`, `Weighted F1 = 0.9991`, `Attack Recall = 1.0000`, `Benign FPR = 0.3824`, `Coverage = 1.0000` (`unk = 1`), `C&C Recall = 0.8667`, `Port Scan Recall = 1.0000`.
  - `v11_7_two_stage`: `Macro F1 = 0.5739`, `Weighted F1 = 0.9992`, `Attack Recall = 0.9999`, `Benign FPR = 0.2206`, `Coverage = 1.0000` (`unk = 0`), `C&C Recall = 0.6667`, `Port Scan Recall = 1.0000`.
- Theo từng capture cho `v11_7_direct` vs `v11_7_two_stage`:
  - `honeypot-5-1` (`1.374` Normal): `direct` `FPR = 0.3180` (`unk = 113`); `two_stage` `FPR = 0.0560` (`unk = 0`).
  - `malware-39-1`: `direct` `Macro F1 = 0.7900`, `C&C F1 = 0.5385`, `FPR = 0.2881`; `two_stage` `Macro F1 = 0.9202`, `C&C F1 = 0.8235`, `FPR = 0.1186`.
  - `malware-44-1`: `direct` `Macro F1 = 0.4851`, `C&C F1 = 0.2759`, `FPR = 0.0047`; `two_stage` `Macro F1 = 0.6078`, `C&C F1 = 0.6486`, `FPR = 0.0000`.
  - `malware-49-1`: `direct` `Macro F1 = 0.3333`, `Port Scan F1 = 0.9999`, `FPR = 1.0000` (`9` Normal); `two_stage` `Macro F1 = 0.3389`, `Port Scan F1 = 0.9999`, `FPR = 0.8889` (`13` Other Attack chưa tách khỏi C&C).
- Khoảng trống DoS/DDoS chưa giải quyết (`validation_17_1_dos_reference`): trên `7.040` mẫu `DoS/DDoS` thuộc capture `malware-17-1` trong VALIDATION, cả `v11_7_direct` lẫn `v11_7_two_stage` đều đạt `DoS/DDoS F1 = 0.0000` (`precision = 0.0`, `recall = 0.0`); `DoS/DDoS` trong TEST toàn phần chỉ có `1` mẫu (`support = 1`), nên năng lực khái quát chéo capture đối với DoS vẫn là hạn chế chưa khắc phục.

## 5. Tích hợp suy luận opt-in và mô phỏng Red/Blue hỗn hợp ngoại tuyến

- **Tích hợp Blue Team opt-in (`v11_inference.py`, `vmware_research.py`, giữ nguyên mặc định V10)**:
  - `V11_7_LOCK` (`reports/v11_7_selection_lock.json`, `V11_7_LOCK_SHA256 = 16dd9c3ba27cbda47d4e5f29b66cd110e3a15a6b767d1317c7ffab920391b462`) được đăng ký qua `REGISTERED_LOCKS`. Khi đặt `DA005_ALLOW_EXPERIMENTAL_V11_MODEL=1`, `DA005_MANIFEST_PUBLIC_CORPUS=1` cùng `DA005_V11_LOCK_SHA256` (và tùy chọn `DA005_V11_ARCH=direct|two_stage`), `registered_scorer` tự mở khóa `direct` (`9` cột `flow_v1`) hoặc `two_stage` (`15` cột `flow_behavioral_v4`) qua `augment_v1_feature_row`, từ chối mọi lock SHA-256 lạ bằng `hash_mismatch` fail-closed.
  - Giao diện [VMwareMonitor.tsx](../frontend/src/components/VMwareMonitor.tsx) đã hiển thị đầy đủ các trường nghiên cứu SOC (`predicted_category`, điểm nhị phân, điểm điều kiện lớp, cờ `Unknown/Unclassified`, `model_version`, SHA-256 artifact, cụm tương quan và triage thủ công tách biệt). V10 (`v1` `0.40` mặc định / `v2` `0.15` opt-in) không thay đổi.
- **Mô phỏng Red/Blue hỗn hợp ngoại tuyến ([simulate_zeek_v11.py](../scripts/simulate_zeek_v11.py), [v11_7_mixed_fixture_simulation.json](../reports/v11_7_mixed_fixture_simulation.json))**:
  - `sanitize_attack_fixture_lines` trích bản ghi Zeek sạch (`13` cột chuẩn `HEADER`, xóa IP/UID/nhãn gốc; nguồn TRAIN `malware-1-1` & `malware-20-1`: `6 C&C` + `6 Port Scan`, `attack_fixture_source_sha256 = 25b81315...`), xen kẽ vào 6 vòng mô phỏng Red Team `ucb1` và `random` (`24` flow/phiên = `12` nền + `6` thao tác fixture + `6` attack fixture; `network_flows_observed = 0`, `ground_truth_status = fixture_only`):
    - **`v11_7_direct`** (`ucb1` & `random`): ghi nhận `24` bản ghi, `duplicates = 0`, `unknown = 0`, `journal_integrity = PASS`, `max_batch_online_difference = 0.0`, phát hiện **`6/6` attack fixture (`3 C&C`, `3 Port Scan`)** ở cả hai chiến lược.
    - **`v11_7_two_stage`** (`ucb1` & `random`): ghi nhận `24` bản ghi, `duplicates = 0`, `unknown = 0`, `journal_integrity = PASS`, `max_batch_online_difference = 0.0`, phát hiện **`4/6` attack fixture (`3 C&C`, `1 Port Scan`, `2 Normal`)** ở cả hai chiến lược.
    - Giới hạn được quan sát minh bạch trên giao dịch tổng hợp `FixtureService`: cả `direct` và `two_stage` đều gắn cờ `14/18` (`ucb1`) và `16/18` (`random`) bản ghi HTTP/DNS giả lập trong bộ nhớ của `FixtureService` là `DoS/DDoS`, cho thấy việc hiệu chuẩn bằng `benign-cal-01`/`02` gắn chặt với phân phối lưu lượng vô hại thực tế trên VMware hơn là lưu lượng tổng hợp của `FixtureService`.

## 6. Kiểm chứng thực thi và giới hạn còn lại

- `compileall` và `pytest` (`test_iot23_v11_7.py`, `test_v11_monitor.py`, `test_v11_fixture_service.py`, `test_iot23_v11_6.py`, `test_continuous_zeek.py`, `test_sentinel_status_contract.py`, `test_architecture_inventory.py`) xác nhận hợp đồng schema, cơ chế fail-closed lock PIN và parity online/batch.
- Cổng **G6 giữ nguyên `PENDING_STUDENT_EVIDENCE`** cho tới khi có phiên tấn công live hợp lệ do học viên trực tiếp thực hiện và niêm phong trong lab cô lập.
