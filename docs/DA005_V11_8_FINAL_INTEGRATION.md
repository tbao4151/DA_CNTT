# DA005 V11-8 — Tích hợp Runtime V11-7, Đánh giá Hỗn hợp 4 Luồng & Phân tích Gốc rễ DoS/DDoS

## 1. Tổng quan và ranh giới nghiệm thu

V11-8 tích hợp hai mô hình V11-7 vào runtime và kiểm tra từ bước đọc log đến bước xuất kết quả SOC. Direct dùng 9 đặc trưng, Two-Stage dùng 15. Các phép thử gồm replay và phiên VMware lành tính. Cấu hình V10 vẫn dùng v1 ở ngưỡng 0,40, với v2 ở ngưỡng 0,15 khi bật thử nghiệm. G6 giữ `PENDING_STUDENT_EVIDENCE`. [Kiểm chứng runtime](../reports/v11_8_runtime_integration.json) · [Hai phiên VMware lành tính](../reports/v11_8_live_benign_vmware.json)

- **Đại diện khóa trước TEST được giữ nguyên**: `v11_7_direct` (`43e2e867b5c624983dc204ca4d201e3e6d15d23b70974c3c3b3cbfbc4bd20373`, `flow_v1`, VAL Macro F1 `0.4313`). `v11_7_two_stage` (`1b7e7e7ddbf786abcfe3592c6cdd48a804f98cbeae5387dd76c13ebf5586f12d`, `flow_behavioral_v4`, VAL Macro F1 `0.4094`) được tích hợp song hành làm phương án nghiên cứu đối chứng, **không** tự chọn lại theo kết quả TEST.
- **Khóa lựa chọn và provenance**: `V11_7_LOCK_SHA256 = 16dd9c3ba27cbda47d4e5f29b66cd110e3a15a6b767d1317c7ffab920391b462`, corpus công khai `90e931f6cd9936380ce79c4b078ca1dc51c995ff20ded45ca6333f26832bb2ea`.

## 2. Hoàn thiện tích hợp Runtime V11-7 (`V11-8a`, commit `7a04d6df`)

- **Metadata & Journal lineage ([v11_inference.py](../src/blue_team_ai/v11_inference.py), [continuous_zeek.py](../src/blue_team_ai/continuous_zeek.py))**: bổ sung `feature_count` vào `V11Scorer.metadata` và lưu `architecture`, `feature_count` trong `lineage` của SQLite `Journal`; giữ nguyên đường chạy V10 khi tắt cờ opt-in.
- **Launcher opt-in ([start_vmware_demo.py](../scripts/start_vmware_demo.py), [launch_local_demo.ps1](../scripts/launch_local_demo.ps1))**: hỗ trợ `--v11-lock-sha256` / `-V11LockSha256` và `--v11-arch direct|two_stage` / `-V11Arch` khi bật đồng thời cờ `--allow-experimental-v11-model` + `--public-corpus-manifest`; từ chối dùng chéo với V2.
- **Trải nghiệm Demo UI tối giản ([VMwareMonitor.tsx](../frontend/src/components/VMwareMonitor.tsx), [vmware-session/page.tsx](../frontend/src/app/vmware-session/page.tsx))**: hiển thị `architecture`, `feature_count`, badge `predicted_binary_class` (`Suspicious`/`Normal`), badge `Unknown/Unclassified`, phân biệt rõ nhãn triage thủ công và thêm liên kết pipeline `/red-team-lab` → `/automated-lab` → `/vmware-session`. Không có nhãn giả hay metric dựng sẵn.
- **Kiểm chứng FastAPI runtime trên artifact `.skops` thật ([verify_v11_7_runtime.py](https://github.com/tbao4151/DA_CNTT/blob/84a25182b6fc54fa060545433418cfbf0dc6c8f3/scripts/verify_v11_7_runtime.py), [v11_8_runtime_integration.json](../reports/v11_8_runtime_integration.json))**: qua `TestClient` + `MonitorSessions` + `Journal` + `Reader` trên `14` flow chuẩn hóa ngoài TRAIN (`4` VMware benign `03` + `6` `honeypot-5-1` + `4` `malware-39-1`):
  - `v11_7_direct` (`9` đặc trưng): `scored = 14`, `candidates = 5` (`C&C: 3`, `Port Scan: 2`, `Normal: 9`), `vmware_benign_slice_candidates = 0`, `reviewed_total = 1`, `journal_reload_match = true`, `max_batch_online_difference = 0.0`, `median_inference_ms = 11.6914`, `stop_status = stopped`.
  - `v11_7_two_stage` (`15` đặc trưng): `scored = 14`, `candidates = 4` (`C&C: 2`, `Port Scan: 2`, `Normal: 10`), `vmware_benign_slice_candidates = 0`, `reviewed_total = 1`, `journal_reload_match = true`, `max_batch_online_difference = 0.0`, `median_inference_ms = 13.0401`, `stop_status = stopped`.

## 3. Kiểm chứng Live VMware Benign & Chrome E2E (`V11-8b`, commit `8bac5b32`)

Chạy xác minh kỹ thuật trên VMware Host-only với cảm biến `Zeek 8.0.11` bằng quyền SSH chỉ đọc tối thiểu (`ignore_checksums = T`, kho session tách biệt khỏi V10), sau đó **STOP** hợp lệ và khôi phục dịch vụ V10 trên `127.0.0.1:8000` + bản build frontend mới trên `127.0.0.1:3000`. Các phiên live mới này được tách biệt hoàn toàn với `0/28` flow lưu trữ trước đó và **không phải chứng cứ tấn công live** ([v11_8_live_benign_vmware.json](../reports/v11_8_live_benign_vmware.json)):

| Mô hình V11-7 live | `health` | `scored` | `candidates` (benign FP) | `predicted_categories` | `median_inference_ms` | Export vs SQLite & offline replay diff | `page_errors` | `STOP` / `reload` |
| --- | --- | ---: | ---: | --- | ---: | --- | ---: | --- |
| `v11_7_direct` (`9` đặc trưng) | `healthy` | `2` | `0` | `Normal: 2` | `17.0155` | `match = true` / `0.0` (`b7203a90...`) | `0` | `true` / `true` |
| `v11_7_two_stage` (`15` đặc trưng) | `healthy` | `2` | `0` | `Normal: 2` | `29.6495` | `match = true` / `0.0` (`6eb83c1e...`) | `0` | `true` / `true` |

Kiểm thử điều khiển giao diện `monitor-controls-smoke.mjs` đạt `PASS` (`STOP despite report failure`, `degraded/zero-candidate indicators`, `full-page export`, `page-local group filter and concurrent triage`).

## 4. Đánh giá hỗn hợp 4 luồng A / B / C / D ([evaluate_mixed_traffic_v11_8.py](https://github.com/tbao4151/DA_CNTT/blob/84a25182b6fc54fa060545433418cfbf0dc6c8f3/scripts/evaluate_mixed_traffic_v11_8.py), [v11_8_mixed_traffic_evaluation.json](../reports/v11_8_mixed_traffic_evaluation.json))

- **Luồng A — Synthetic Contract Fixture (`software_contract_only`)**: `FixtureService` sinh `8/9` dòng `tcp/80 http` (`orig_bytes=21`, `resp_bytes=52`, `duration=0.025`) và `1/9` dòng `udp/53 dns`. Trong `TRAIN`, `dst_port=80` có `14.402` mẫu `DoS/DDoS` so với `160` mẫu `Normal`; đồng thời tập hiệu chuẩn `benign-cal-01`/`02` (`29` flow) có **`0` flow HTTP/80** (chỉ gồm `ssh/22` và `dns/53`). Vì vậy cả `direct` và `two_stage` đều ghi `0/1` FP trên `udp/53 dns` và `8/8` FP (`DoS/DDoS`) trên `tcp/80 http` tổng hợp — xác nhận đây là lệch phân phối fixture HTTP/80 so với tập hiệu chuẩn chứ không sửa ép fixture/mô hình.
- **Luồng B — Public Provenance Mixed Replay (`12` vòng x `3` flow = `36` flow/phiên, ngoài V11 TRAIN, exploratory)**:

| Mô hình / Chính sách | Tổng / Attack | Attack Recall | Benign FPR | Macro F1 (lớp hiện diện) | Weighted F1 | Unknown | Parity `max_diff` / Integrity |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `direct` · `random` | `36` (`10` Atk) | `1.0000` (`10/10`) | `0.2308` (`6/26`) | `0.6049` | `0.7975` | `3` | `0.0` / `PASS` |
| `direct` · `ucb1` | `36` (`5` Atk) | `1.0000` (`5/5`) | `0.1935` (`6/31`) | `0.8143` | `0.8758` | `3` | `0.0` / `PASS` |
| `two_stage` · `random` | `36` (`10` Atk) | `1.0000` (`10/10`) | **`0.0000` (`0/26`)** | `0.7143` | `0.9206` | `0` | `0.0` / `PASS` |
| `two_stage` · `ucb1` | `36` (`4` Atk) | `1.0000` (`4/4`) | **`0.0000` (`0/32`)** | `1.0000` | `1.0000` | `0` | `0.0` / `PASS` |

*(Ghi chú: `DoS/DDoS` không đưa vào replay công khai vì ngoài `44-1` không còn mẫu `DoS` TEST độc lập; Red Team `choose_scenario` không truyền nhãn sang Blue Team.)*

- **Luồng C — VMware Domain-Shift Runtime Replay (`28` flow VMware vô hại chưa train + phép thử hỗn hợp offline `42` flow)**:
  - **28 flow vô hại VMware qua `Reader -> Journal -> V11Scorer`**: cả `v11_7_direct` và `v11_7_two_stage` đạt **`0/28` FP (`0.0000`)**, `Weighted F1 = 1.0000`, `Unknown = 0`, `delta = 0.0`, `journal_integrity = PASS`.
  - **Hỗn hợp offline `28` VMware benign + `14` public attack (`6 C&C`, `6 Port Scan`, `2 Other Attack`; gắn nhãn rõ `not_live_attack_evidence`)**:
    - `direct`: `Benign FPR = 0/28 (0.0)`, `Attack Recall = 14/14 (1.0000)`, `Macro F1 = 0.6731`, `Weighted F1 = 0.9084`, `delta = 0.0`.
    - `two_stage`: `Benign FPR = 0/28 (0.0)`, `Attack Recall = 13/14 (0.9286)`, `Macro F1 = 0.6879`, `Weighted F1 = 0.9077`, `delta = 0.0`.
- **Luồng D — Live Telemetry**: tham chiếu mục 3 (`0/2` FP cho cả hai mô hình V11-7 trên live VMware SSH benign; `G6 = PENDING_STUDENT_EVIDENCE`).

## 5. Phân tích gốc rễ điểm yếu `DoS/DDoS` (`F1 = 0,0` trên `17-1`, [v11_8_dos_root_cause_analysis.json](../reports/v11_8_dos_root_cause_analysis.json))

| Capture (Split) | Nhãn | Support | Tỷ lệ thiếu `dur/orig_b/resp_b` | `orig_pkts` phổ biến | `resp_pkts` phổ biến | `unique_dst_ip` | `top_dst_ports` |
| --- | --- | ---: | ---: | --- | --- | ---: | --- |
| `malware-34-1` (`train`) | `DoS/DDoS` | `14.394` | `0.9991` | `0` (`14.260`) | `0` (`14.394`) | `3` | `80` (`14.393`) |
| `malware-60-1` (`train`) | `DoS/DDoS` | `39.567` | `0.9995` | `0` (`39.547`) | `0` (`39.567`) | `15` | `62336` (`39.547`) |
| `malware-17-1` (`validation`) | `DoS/DDoS` | `7.040` | `0.0000` | `2` (`7.040`) | `0` (`7.036`) | `7.039` | `52869` (`7.040`) |
| `malware-17-1` (`validation`) | `Port Scan` | `14.075` | `0.0000` | `2` (`14.071`) | `0` (`14.075`) | `14.073` | `8081` (`7.037`), `80` (`6.334`) |
| `malware-17-1` (`validation`) | `Other Attack` | `7.030` | `0.0000` | `2` (`7.030`) | `0` (`7.029`) | `7.029` | `37215` (`7.030`) |
| `malware-44-1` (`test`) | `DoS/DDoS` | `1` | `0.0000` | `1.305.034` (`1`) | `0` (`1`) | `1` | `80` (`1`) |

- **Kết luận nguyên nhân**:
  1. Dữ liệu `DoS/DDoS` trong `TRAIN` (`34-1`, `60-1`) tập trung vào vài đích (`3`–`15` IP), `99,9%` thiếu `duration`/`bytes` và `orig_pkts=0`. Ngược lại, `7.040` mẫu `DoS/DDoS` ở `17-1` phát tán tới `7.039` IP đích khác nhau qua cổng cố định `52869`, đủ `duration` (`~2e-6 s`), `orig_pkts=2`, giống hệt cấu trúc từng flow của `Port Scan` (`14.075`) và `Okiru` (`7.030`) trong cùng `17-1`.
  2. **Không mất phát hiện tấn công ở tầng nhị phân**: cả `v11_7_direct` và `v11_7_two_stage` đều phát hiện **`7.040/7.040` (100%, `0` mẫu lọt thành Normal)** trên `17-1`; lỗi chỉ là phân nhầm nhánh con đa lớp (`direct` gán `6.840` Port Scan + `196` Unknown + `4` C&C; `two_stage` từ chối an toàn `7.036` mẫu thành `Unknown/Unclassified` + `4` C&C).
  3. **Quyết định khoa học**: vì không còn capture DoS công khai độc lập ngoài `34-1`/`60-1` (TRAIN), `17-1` (VALIDATION) và `44-1` (`support=1`, TEST), nhóm **không** mở lại vòng train/tune ăn theo cổng `52869` của `17-1` hay mở rộng dataset chỉ để tăng dòng; ghi nhận trung thực đây là giới hạn tách lớp DoS ở mức single-flow khi thiếu nguồn DoS đa dạng.
