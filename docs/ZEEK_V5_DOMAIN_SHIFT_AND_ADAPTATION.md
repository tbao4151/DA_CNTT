# DA005 V5 · Phân tích Domain Shift, Hiệu chỉnh Zeek & Thích nghi Mô hình (G1/G2)

Tài liệu báo cáo kết quả nghiên cứu nguyên nhân tỷ lệ cảnh báo sai (FPR) cao `81%–86%` của mô hình công khai IoT-23 trên môi trường VMware Host-only, biện pháp khắc phục ở tầng cảm biến và so sánh các phương án thích nghi miền dữ liệu, hiệu chỉnh xác suất và phát hiện bất thường theo [Kế hoạch tổng thể v1.1](DA005_MASTER_PLAN.md).

Dữ liệu chi tiết ẩn danh lưu tại [zeek_v5_domain_adaptation_20261129.json](../reports/zeek_v5_domain_adaptation_20261129.json).

## 1. Chẩn đoán nguyên nhân gốc ở cấp đặc trưng & môi trường

Đối chiếu giữa `iot23_train` (`4.663` flow), `vmware_pre_checksum_fix` (`26` flow duy nhất từ `37` bản ghi trên `5` snapshot trước V5), và các phiên bình thường sau hiệu chỉnh (`vmware_post_checksum_fix_calibration` `29` flow; `vmware_post_checksum_fix_heldout` `16` flow) cho thấy **2 nguyên nhân gốc**:

1. **Tạo tác Checksum Offload trên NIC ảo VMware (`bad_resp_checksum_flows = 30/37`)**:
   - Trước hiệu chỉnh, Ubuntu guest bật `tx-checksumming: on` trong khi Zeek mặc định không bỏ qua checksum (`NO_IGNORE_CHECKSUMS`). Zeek đánh dấu `history` chứa ký tự `c` (gói phản hồi hỏng checksum), bỏ qua gói trả lời nên `30/31` flow TCP bị ghi nhận thành `resp_pkts = 0` (`92,31%`), `conn_state = OTH`, `service = None` (`92,31%`) và tỷ lệ cửa sổ TCP không phản hồi trung vị `win_orig_tcp_zero_resp_ratio_60s = 1,0`.
   - Sau khi bật cấu hình chính thức của Zeek `redef ignore_checksums = T;` trong `local.zeek` và triển khai lại qua `zeekctl deploy`, **tất cả 3 phiên bình thường thu thập độc lập** (`benign-cal-01`, `benign-cal-02`, `benign-heldout-03`, tổng `45` flow) ghi nhận **`0` lỗi checksum**, **`0` TCP `resp_pkts = 0`**, trạng thái TCP chuẩn (`RSTO`/`SF`) và tỷ lệ thiếu `service` giảm từ `92,31%` xuống `31%`.
2. **Ghi nhớ cổng nguồn/đích và lệch phân phối kích thước gói trong baseline LR 9 đặc trưng**:
   - Ngay cả **sau khi sửa checksum Zeek**, `lr_v1_9feat_baseline` vẫn báo sai `19/29` (`65,5%`) trên `cal` và `6/16` (`37,5%`) trên `heldout` do phụ thuộc `src_port`/`dst_port` và phân phối `orig_bytes` (trung vị `29 B` trên IoT-23 so với `2.349 B` trên phiên SSH VMware).

## 2. Phân tách dữ liệu & quy tắc chống rò rỉ

- **Tập nguồn IoT-23**: fit chỉ trên `TRAIN` (`4.663` flow), chọn ngưỡng/hiệu chỉnh chỉ trên `VALIDATION` (`3.661` flow). Tập `TEST` (`4.660` flow) đã từng được kiểm tra ở V3/G2 nên **được gắn nhãn rõ là `exploratory_previously_inspected_test`** và không dùng để chọn mô hình/ngưỡng.
- **Tập ngoại lai & kiểm chứng sạch hoàn toàn độc lập**: `external_8_1` (`10.403` flow) và `unseen_benign_somfy_7_1` (`130` flow).
- **Dữ liệu bình thường VMware Host-only (sau sửa checksum)**: thu thập `3` phiên tách biệt theo thời gian qua `collect_hostonly_benign_baseline.py` với nhãn `unadjudicated_operator_benign_session`:
  - `benign-cal-01` + `benign-cal-02` (`29` flow): chỉ dùng cho calibration / target benign background.
  - `benign-heldout-03` (`16` flow): **giữ kín tuyệt đối (held-out)**, chỉ đánh giá một lần cuối cùng. Vì chưa có phiên tấn công G6 được kiểm soát, `Attack Recall` trên VMware giữ nguyên trạng thái `PENDING_STUDENT_EVIDENCE`.

## 3. So sánh các phương án mô hình & phát hiện bất thường

| Phương án | Ngưỡng | VAL PR-AUC | eTEST F1 (P / R / FPR) | eTEST PR-AUC | External 8-1 F1 | Somfy-01 FP | Pre-Fix VMware FP | Cal VMware FP | **Held-out VMware FP** |
|---|---:|---:|---|---:|---:|---:|---:|---:|---:|
| Rule: `TCP & resp_pkts=0` | 0,50 | 0,8133 | 0,1600 (0,090 / 0,714 / 0,022) | 0,0652 | 1,0000 | 0/130 | 22/26 | 0/29 | **0/16** |
| Rule: `+ win_count>=3` | 0,50 | 0,7511 | 0,1818 (0,104 / 0,714 / 0,019) | 0,0753 | 0,9999 | 0/130 | 8/26 | 0/29 | **0/16** |
| LR v1 (9 feat baseline) | 0,40 | 0,0557 | 0,0756 (0,040 / 0,786 / 0,057) | 0,0236 | 0,9999 | 9/130 | 23/26 | 19/29 | **6/16** (37,5%) |
| LR Causal Window (13 feat) | 0,25 | 0,2647 | 0,2174 (0,128 / 0,714 / 0,015) | 0,1818 | 0,9562 | 1/130 | 23/26 | 1/29 | **1/16** (6,25%) |
| LR 13 feat + Platt Calibrated | 0,50 | 0,2647 | 0,2041 (0,143 / 0,357 / 0,007) | 0,1703 | 1,0000 | 1/130 | 22/26 | 0/29 | **0/16** |
| LR 13 feat Domain-Adapted | 0,25 | **0,3584** | **0,2381** (**0,143** / 0,714 / **0,013**) | **0,1897** | 0,9562 | 1/130 | 23/26 | 0/29 | **0/16** |
| Random Forest (13 feat) | 0,25 | 0,2101 | 0,0424 (0,023 / 0,357 / 0,047) | 0,0930 | 0,9934 | 45/130 | 23/26 | 1/29 | **1/16** |
| Isolation Forest (13 feat, benign) | 0,7162 | 0,0946 | 0,0723 (0,044 / 0,214 / 0,014) | 0,0170 | 0,0000 | 1/130 | 0/26 | 2/29 | **2/16** (12,5%) |

## 4. Kết luận & Trạng thái nâng cấp

1. Sửa checksum Zeek (`redef ignore_checksums = T;`) giải quyết tận gốc tạo tác `conn_state=OTH` / `resp_pkts=0`.
2. Trên tầng mô hình, bỏ cổng + 6 đặc trưng cửa sổ 60s + tái trọng số nền sạch mục tiêu (`lr_causal_window_13feat_domain_adapted`) đạt `0/16` cảnh báo nhầm trên tập kiểm tra VMware giữ kín (`benign-heldout-03`), giữ `0,77%` (`1/130`) trên `Somfy-01`, và cải thiện `eTEST F1` từ `0,0756` lên `0,2381` (`PR-AUC` `0,0236 -> 0,1897`).
3. Phương pháp phát hiện bất thường không giám sát (`Isolation Forest`) chỉ đạt `eTEST F1=0,0723`, `8-1 F1=0,0000` và `2/16` FP trên VMware held-out, kém hơn hẳn mô hình hồi quy có đặc trưng thời gian.
4. **Quyết định an toàn (G2/G4)**: Vì chưa có dữ liệu tấn công lab VMware được 2 người gán nhãn độc lập (`G6 PENDING_STUDENT_EVIDENCE`), **chưa tự động nâng cấp model mặc định ngoài trạng thái `experimental`**; giữ mô hình JSON v1 làm fallback mặc định và tích hợp mô hình 13 đặc trưng v2 ở Increment V5-2 dưới cờ opt-in rõ ràng.
