# DA005 V11-6 · Báo cáo Nghiên cứu Mở rộng Corpus và Cải thiện Mô hình Đa lớp

**Ngày thực hiện:** 30/11/2026 · **Master Plan:** v1.3 · **Trạng thái tích hợp:** `experimental_research_only` (không thay thế V10 baseline `v1` 0,40 / `v2` 0,15; G6 giữ `PENDING_STUDENT_EVIDENCE`).

---

## 1. Động cơ và chẩn đoán nguyên nhân hạn chế ở V11-2

Phân tích [v11_heldout_evaluation.json](../reports/v11_heldout_evaluation.json) và [v11_selection_lock.json](../reports/v11_selection_lock.json) chỉ ra 5 nguyên nhân chính khiến mô hình V11-2 (`direct HGB`, 9 đặc trưng `flow_v1`) đạt `Macro F1 TEST = 0,1692`, `FPR VALIDATION = 77,02%`, `0/30 C&C` đúng nhóm và `19.038/35.727` quyết định `Unknown/Unclassified`:

1. **Độ phủ lớp theo split bị lệch nặng**: `TRAIN` V11-1 chỉ có `3` flow `Okiru`, còn `VALIDATION` và `TEST` đều có `0` flow `DoS/DDoS`; `TEST` chỉ có `101` flow `Normal` và `30` flow `C&C` (chủ yếu một capture `7-1`).
2. **Học nhầm theo cổng và quá khớp trọng số cân bằng cứng (`class_weight="balanced"`)**: Khi tỷ lệ lớp mất cân bằng tới `> 22.000:1`, `balanced` đẩy xác suất dương rất cao trên nền bình thường (`FPR VALIDATION` `76,08%` với Binary LR và `77,02%` với Direct HGB).
3. **Từ chối quá mức do kết hợp `temperature = 4,0` và ngưỡng nhận nhóm `0,50`**: Làm phẳng phân phối điều kiện dẫn tới `53,29%` toàn bộ tập TEST V11-2 rơi vào `Unknown/Unclassified` (trong đó `18.868/18.893` `Other Attack`).
4. **Nhóm `Other Attack` pha tạp giữa `Okiru` và các nhãn ghép `C&C-*`**: Khi phân tách lại các biến thể `C&C-*` sang `C&C` trong `iot23-behavior-v2`, cấu trúc hành vi đồng nhất hơn nhưng vẫn phụ thuộc mạnh sự tương đồng host/kịch bản.
5. **Chuyển miền sang VMware Host-only**: Mọi mô hình chỉ học từ IoT-23 không qua cân chỉnh nền VMware đều coi đặc trưng SSH/DNS ngắn của Host-only là bất thường (`11/16` FP trên `benign-heldout-03` và `1/1` trên `benign-vmnet2-01`).

---

## 2. Corpus mở rộng `DA005-IoT23-V11.6` và Protocol khóa trước TEST

Thiết kế [v11_6_iot23_design.json](../reports/v11_6_iot23_design.json) và [v11_6_iot23_manifest.json](../reports/v11_6_iot23_manifest.json) (khóa tại commit `c5ce02faaa9431910a5d26d993cf244a7a429b55` trước khi chạy chọn lọc và đánh giá) mở rộng lên **22 capture IoT-23 trên 14 địa chỉ IP thiết bị chủ thể tách biệt hoàn toàn giữa các split**:

| Split | Số capture | Tổng flow sạch | Normal | Port Scan | DoS/DDoS | Other Attack *(gộp `FileDownload`)* | C&C |
|---|---:|---:|---:|---:|---:|---:|---:|
| **TRAIN** | 14 | **287.767** | 75.547 | 115.599 | 53.961 | 27.478 *(27.475 + 3)* | 15.182 |
| **VALIDATION** | 4 | **65.203** | 2.894 | 31.247 | 7.040 | 23.970 | 52 |
| **TEST (ngoài TRAIN/VAL V11-6; chỉ `39-1` và `49-1` chưa từng dùng trước V11-6)** | 4 (`honeypot-5-1`, `39-1`, `44-1`, `49-1`) | **42.803** | 1.653 | 41.096 | 1 | 13 | 40 |
| **Tổng cộng** | **22** | **395.773** | 80.094 | 187.942 | 61.002 | 51.461 | 15.274 |

- **Đính chính provenance giữa các thế hệ thực nghiệm V3–V11-6**:
  - `honeypot-5-1` (`1.374` flow, raw SHA-256 `f36db06e7d6ba736...`) từng là `TEST` trong `iot23-zeek-benchmark` (`V3`/`V5`/`V7`).
  - `malware-44-1` (`237` flow, raw SHA-256 `12cd99bcda78140d...`) từng là `TRAIN` trong `iot23-zeek-benchmark` (`V3`, là tập trong huấn luyện của `Frozen v1` và `Frozen v2`).
  - Chỉ **`malware-39-1` (`21.257` flow)** và **`malware-49-1` (`19.935` flow)** (`41.192` flow) là hai capture thực sự chưa từng xuất hiện ở bất kỳ split hay benchmark nào trước lần chạy V11-6 `evaluate`. Các capture V3 khác (`42-1`, `20-1`, `honeypot-4-1`, `21-1`) đều đặt trong `TRAIN` của V11-6.
  - Không có bất kỳ trùng lặp `UID`, `(ts, 5-tuple)` hoặc địa chỉ thiết bị chủ thể nào giữa `TRAIN`/`VALIDATION`/`TEST` của V11-6 (`cross_split_duplicate_uids = 0`, `cross_split_subject_addresses = 0`). Do `honeypot-5-1` và `malware-44-1` từng được sử dụng ở lịch sử V3, toàn bộ cụm `TEST` V11-6 được phân loại là **benchmark đối chứng giữ ngoài TRAIN/VALIDATION của V11-6**, không tuyên bố là tập held-out thuần khiết trên cả 4 capture.
- **Quy tắc chọn mô hình khóa trước TEST (`LOCK_SHA256 = 7e87e01d0506f79955f0b18376d738d16675166bfa28767a9ffd693f97557dd0`)**: So sánh `3` họ đặc trưng (`flow_v1`, `behavioral_portless_v3`, `behavioral_causal_v3`), `4` cấu hình học & cân bằng (`lr_balanced`, `hgb_balanced`, `hgb_sqrt` với trọng số căn bậc hai chặn trần `20,0`, `rf_sqrt`), `3` kiến trúc (`binary`, `direct`, `two_stage`), nhiệt độ `{0,5; 1; 1,5; 2; 3}`, ngưỡng phát hiện `{0,2; 0,35; 0,5; 0,65; 0,8}`, ngưỡng từ chối `{0,35; 0,5; 0,65; 0,8}`. Đại diện được chọn phải thỏa ràng buộc `benign_fpr <= 0,15` và `coverage >= 0,65` trên `VALIDATION`, tối đa `macro_f1`.

---

## 3. Kết quả Chọn lọc trên VALIDATION (`65.203` flow)

Trong [v11_6_selection_lock.json](../reports/v11_6_selection_lock.json):
- **Ràng buộc `benign_fpr <= 0,15` phát huy tác dụng ngay trên VALIDATION**:
  - `V11-6 direct` (`flow_v1`, `hgb_balanced`, `T=3,0`, `th=0,35`, `rej=0,50`): đạt `Macro F1 = 0,4508` (so với `0,2705` ở V11-2), **`benign FPR = 0,62%`** (`0,0062`, giảm mạnh từ `77,02%` của V11-2), `Attack Recall = 94,99%`, `coverage = 76,70%`.
  - `V11-6 two_stage` (`flow_v1`, `hgb_balanced`, `T=[1,0; 3,0]`, `th=0,20`, `rej=0,35`): đạt `Macro F1 = 0,3806`, `benign FPR = 0,59%`, `Attack Recall = 90,04%`, `coverage = 93,34%`.
  - `V11-6 binary` (`flow_v1`, `hgb_balanced`, `T=1,0`, `th=0,20`): đạt `Binary Macro F1 = 0,7139`, `benign FPR = 0,59%`, `Attack Recall = 90,04%`.
- **So sánh ablation đặc trưng không cổng (`behavioral_portless_v3` & `behavioral_causal_v3`) trên VALIDATION**:
  - Bỏ cổng ở tầng flow đơn lẻ (`behavioral_portless_v3`) khiến trọng số `balanced`/`sqrt` dự đoán sai `75,4%–76,0%` lớp `Normal` trên các host unseen (`Validation` chọn ngưỡng cao `0,8` mới kéo FPR xuống `0,0%–0,07%`, làm giảm `Attack Recall` còn `45,2%`).
  - Khi bổ sung 6 đặc trưng cửa sổ nhân quả 60s (`behavioral_causal_v3`), `hgb_balanced` & `hgb_sqrt` ổn định được `benign FPR` về `3,11%–3,84%` ở `coverage ~100%` (`Attack Recall ~50,1%–52,4%`, `Macro F1 = 0,173–0,209`).
- **Hạn chế còn tồn tại trên VALIDATION**: Dù `TRAIN` có `53.961` flow `DoS/DDoS` (từ `34-1` và `60-1` trên `192.168.1.195`), cả ba mô hình đa lớp không nhận diện được `7.040` flow `DoS/DDoS` trên capture unseen `17-1` (`DoS/DDoS F1 VALIDATION = 0,0`), cho thấy mẫu DoS giữa các họ malware IoT-23 (`Mirai`/`Kenjiro`) khác biệt lớn.

---

## 4. Đánh giá Đối chứng trên Tập TEST V11-6 (`42.803` flow)

Sau kiểm tra tái lập `VALIDATION` (`confusion_matrix` và `Brier` khớp `atol=1e-12`, `PASS`), [v11_6_heldout_evaluation.json](../reports/v11_6_heldout_evaluation.json) ghi nhận kết quả trên 4 capture TEST (`1` thuộc V3 TRAIN của `v1`/`v2`, `1` thuộc V3 TEST, `2` chưa từng mở trước V11-6):

| Mô hình | Ngưỡng / Từ chối | Macro F1 | Weighted F1 | Benign FPR (`FP/1.653`) | Attack Recall (`41.150`) | C&C Recall (`40`) | Port Scan F1 (`41.096`) | Coverage (`Unknown`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `Frozen v1` (9 feat, nhị phân) | `0,40` / — | `0,3955` | `0,6513` | `17,06%` (`282`) | `51,03%` | — | — | `100,0%` (`0`) |
| `Frozen v2` (13 feat causal, nhị phân) | `0,15` / — | `0,0366` | `0,0052` | **`5,32%` (`88`)** | `0,13%` *(bỏ sót Scan)* | — | — | `100,0%` (`0`) |
| `V11-2 Direct HGB` (tham chiếu) | `0,40` / `0,50` | **`0,5194`** | `0,9888` | `41,74%` (`690`) | **`100,00%`** | `10,0%` (`4/40`) | **`0,9999`** | `98,72%` (`548`) |
| `V11-6 Binary HGB` (nhị phân) | `0,20` / — | **`0,9604`** | `0,9943` | `14,04%` (`232`) | **`99,99%`** | — | — | `100,0%` (`0`) |
| `V11-6 Direct HGB` (`locked winner`) | `0,35` / `0,50` | `0,3646` | `0,8803` | `27,59%` (`456`) | `100,00%` | `25,0%` (`10/40`) | `0,8830` | `79,43%` (`8.804`) |
| `V11-6 Two-Stage HGB` (đa lớp 2 tầng) | `0,20` / `0,35` | `0,4390` | **`0,9957`** | **`14,04%` (`232`)** | **`99,99%`** | **`67,5%` (`27/40`)** | **`0,9997`** | **`100,0%` (`1`)** |

**Phân tích trung thực kết quả TEST:**
1. **`V11-6 Two-Stage HGB` tổng quát hóa tốt hơn `Direct HGB` và vượt trội `V11-2` ở các chỉ tiêu vận hành**: giảm `benign FPR` từ `41,74% -> 14,04%` (trên `honeypot-5-1` nâng độ chính xác `Normal` từ `52,33%` lên `84,86%`), tăng `C&C Recall` từ `10,0% (4/40)` lên **`67,5% (27/40)`**, giữ `Attack Recall = 99,99%` và đạt `coverage ~100%` (`Unknown = 1` vs `548` và `8.804`).
2. **Giới hạn support lớp `DoS/DDoS`**: Tập TEST V11-6 chỉ có **`1` flow `DoS/DDoS`** (nằm trong `malware-44-1`, trùng với V3 `TRAIN`), nên kết quả `1/1` (`Precision 0,0123–0,0139`) **không** chứng minh khả năng phát hiện `DoS/DDoS`. Trên `VALIDATION` (`17-1`, `7.040` `DoS/DDoS`), cả `Direct` lẫn `Two-Stage` đều có `DoS/DDoS F1 = 0,0`.
3. Vì sao `V11-2 Direct` có `Macro F1 = 0,5194` nhỉnh hơn `two_stage` (`0,4390`)? Chủ yếu do `TEST` chỉ có `13` flow `Other Attack` và `1` flow `DoS/DDoS`; `V11-2 Direct` đúng `13/13 Other Attack` trong khi `V11-6` phân loại `13` flow `malware-49-1` thành `C&C`, nhưng đổi lại `V11-2` gánh `41,74% benign FPR` và chỉ bắt `4/40` `C&C`.
4. **Tốc độ suy luận đo trực tiếp trên 42.803 flow TEST**: `V11-6 Binary` (`single_median = 6,513 ms`, batch `229.902 flow/s`); `V11-6 Direct` (`10,230 ms`, `77.704 flow/s`); `V11-6 Two-Stage` (`14,446 ms`, `68.801 flow/s`).

### 4.1. Phân rã kết quả theo từng capture trong TEST ([v11_6_heldout_evaluation.json](../reports/v11_6_heldout_evaluation.json))

| Capture (nguồn gốc V3) | Support Normal / Attack | `Frozen v1` (Acc / FPR / Rec) | `Frozen v2` (Acc / FPR / Rec) | `V11-2 Direct` (Acc / MF1 / FPR / Unk) | `V11-6 Binary` (Acc / MF1 / FPR / Rec) | `V11-6 Direct` (Acc / MF1 / FPR / Unk) | `V11-6 Two-Stage` (Acc / MF1 / FPR / Rec) |
|---|---|---|---|---|---|---|---|
| **`honeypot-5-1`** *(V3 TEST)* | `1.374 / 0` | `80,71%` / `19,29%` / — | `95,05%` / `4,95%` / — | `52,33%` / `0,6871` / `47,67%` / `490` | `84,86%` / `0,9181` / `15,14%` / — | `69,14%` / `0,8176` / `30,86%` / `172` | `84,86%` / `0,9181` / `15,14%` / — |
| **`malware-44-1`** *(V3 TRAIN)* | `211 / 26` | `99,58%` / `0,47%` / `100%` | `97,89%` / `2,37%` / `100%` | `88,61%` / `0,6651` / `0,95%` / `15` | `99,58%` / `0,9894` / `0,47%` / `100%` | `89,03%` / `0,3931` / `0,47%` / `15` | `95,36%` / `0,6431` / `0,47%` / `100%` |
| **`malware-39-1`** *(unseen V1–V11)* | `59 / 21.198` | `98,82%` / `22,03%` / `98,88%` | `0,21%` / `23,73%` / `0,00%` | `99,87%` / `0,8240` / `40,68%` / `26` | `99,93%` / `0,9325` / `23,73%` / `100%` | `99,90%` / `0,7932` / `37,29%` / `9` | `99,93%` / `0,8162` / `23,73%` / `100%` |
| **`malware-49-1`** *(unseen V1–V11)* | `9 / 19.926` | `0,10%` / `33,33%` / `0,07%` | `0,18%` / `11,11%` / `0,14%` | `99,91%` / `0,5000` / `100%` / `17` | `99,94%` / `0,4998` / `100%` / `99,98%` | `56,70%` / `0,2294` / `100%` / `8.608` | `99,87%` / `0,3333` / `100%` / `99,98%` |

### 4.2. Kiểm toán tính khóa trước TEST (`selection_lock` vs `evaluate`)

- **Dòng thời gian xác minh thực tế từ filesystem và lịch sử Git (`30/11/2026 UTC`)**:
  - `02:29:08Z`: Commit `c5ce02faaa9431910a5d26d993cf244a7a429b55` (`V11-6a`) khóa `v11_6_iot23_design.json`, `v11_6_iot23_manifest.json` và hàm `selection()`.
  - `02:36:41–42Z`: Các artifact `.skops` (`binary=f170c3c6...`, `direct=265f3cb8...`, `two_stage=6973f3c2...`) được ghi sau khi fit trên `TRAIN`/`VALIDATION`.
  - `02:40:46Z`: `selection-01/lock.json` (`7e87e01d0506f79955f0b18376d738d16675166bfa28767a9ffd693f97557dd0`) và `reports/v11_6_selection_lock.json` được ghi hoàn chỉnh.
  - `02:41:21Z` và `02:43:25Z`: Hai lần chạy `evaluate` lỗi kỹ thuật (`service=None` cho `score_zeek_research_rows` khi chấm `Frozen v1`/`v2`, và đường dẫn sai thư mục `benign-heldout-03`). Diff `c5ce02f..04fbad9` trên `benchmark_iot23_v11_6.py` chỉ sửa wrapper `eval_vmware_benign`/`load_split` và thêm `V11_6_WINDOW_MAX_FLOWS_PER_HOST = 256` trước khi chạy `select`, không hề sửa logic chọn lọc hay mở `TEST` khi tạo `lock.json`.
  - `02:45:20Z`: Chạy `evaluate` thành công một lần, xuất `reports/v11_6_heldout_evaluation.json` (`sha256=cfb58220...`).
- **Giới hạn quy trình minh bạch**: Khác với V11-2 (commit `84930dd` đẩy `lock` trước khi chạy `evaluate`), ở V11-6 tệp `reports/v11_6_selection_lock.json` được commit cùng lúc với `reports/v11_6_heldout_evaluation.json` trong `04fbad9` (`02:46:54Z`). Vì vậy bằng chứng khóa trước `TEST` của V11-6 dựa trên timestamp hệ thống tệp + đối chiếu SHA/diff chứ chưa có commit Git riêng giữa bước `select` và `evaluate`. Các vòng sau (`V11-7b`) khắc phục triệt để bằng cách commit/push `selection_lock` riêng trước khi chạy `evaluate`.

---

## 5. Kiểm tra Chuyển miền trên Lưu lượng Lành tính VMware Host-only

| Tập VMware Lành tính (`attack_recall_status = PENDING_STUDENT_EVIDENCE`) | `Frozen v1` (`0,40`) | `Frozen v2` (`0,15`) | `V11-2 Direct` | `V11-6 Binary` | `V11-6 Direct` | `V11-6 Two-Stage` |
|---|---:|---:|---:|---:|---:|---:|
| `benign-heldout-03` (`16` flow giữ kín) | `6/16` (`37,5%`) | **`0/16` (`0,0%`)** | `11/16` (`68,8%`) | `8/16` (`50,0%`) | `11/16` (`68,8%`) | `8/16` (`50,0%`) |
| `benign-vmnet2-01` (`1` flow live SSH V11) | `1/1` (`100%`) | **`0/1` (`0,0%`)** | `1/1` (`100%`) | `1/1` (`100%`) | `1/1` (`100%`) | `1/1` (`100%`) |

**Kết luận giới hạn rõ ràng:** Mở rộng corpus IoT-23 đa dạng hơn cải thiện rõ rệt phân loại nhị phân và phát hiện C&C/lành tính **trong nội bộ hệ sinh thái IoT-23**, nhưng **không giải quyết triệt để domain shift sang lưu lượng VMware Ubuntu desktop/server** nếu mô hình không được cân chỉnh với dữ liệu nền của môi trường đích (như `Frozen v2` đã chứng minh `0/16` và `0/1`). Do đó mọi artifact `V11-6` chỉ phục vụ nghiên cứu đối chứng ngoại tuyến (`experimental_research_only`), không nâng thành mặc định; V10 (`v1` 0,40 / `v2` 0,15) được giữ nguyên vẹn và **G6 tiếp tục ở trạng thái `PENDING_STUDENT_EVIDENCE`**.
