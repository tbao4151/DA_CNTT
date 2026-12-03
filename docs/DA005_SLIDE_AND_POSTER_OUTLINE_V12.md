# DA005 · Dàn ý Slide Bảo vệ & Bố cục Poster (Phiên bản V12)

**Đề tài:** Ứng dụng AI trong phân tích nhật ký hệ thống và phát hiện tấn công  
**Sản phẩm:** SENTINEL LAB — AI-Powered Mini-SIEM & SOC Cybersecurity Platform  
**Học phần:** Dự án CNTT — Trường Đại học Tôn Đức Thắng (TDTU)  
**Nhóm sinh viên:** Nguyễn Văn Thiên Bảo (`52300179`) & Đặng Triệu Vỹ (`52300274`)  
**Giảng viên hướng dẫn:** Trương Đình Tú | **Mốc nộp:** `04/12/2026` | **Master Plan:** `v1.4`

---

## Dàn ý ban đầu cho 12 slide (12–15 phút)

Bản nộp cuối kỳ gồm 13 slide kèm ghi chú. Bảng dưới ghi cấu trúc ở giai đoạn thiết kế. [Danh mục hồ sơ bàn giao](DA005_FINAL_SUBMISSION.md)

| STT | Tiêu đề Slide | Nội dung chính trên Slide | Số liệu / Hình minh họa | Gợi ý thuyết trình |
|---|---|---|---|---|
| 1 | Trang bìa & Định vị đề tài | Tên đề tài, tên sản phẩm **SENTINEL LAB**, nhóm tác giả (`52300179`, `52300274`), GVHD Trương Đình Tú, repository GitHub. | Huy hiệu TDTU, nhãn `Mini-SIEM + Zeek conn.log + SOC`. | Mở đầu 30 giây: nêu rõ DA005 là nguyên mẫu Mini-SIEM ứng dụng AI trên `conn.log`, không thay thế SIEM doanh nghiệp 24/7. |
| 2 | Bài toán, Phạm vi & Câu hỏi nghiên cứu | Hạn chế của phân tích log thủ công và rule tĩnh; lựa chọn Zeek `conn.log`; 5 câu hỏi nghiên cứu `RQ1–RQ5` (từ phát hiện từng flow, cửa sổ thời gian, domain shift VMware tới đa lớp & từ chối phân loại). | Sơ đồ `RQ1–RQ5`, bảng phân biệt `Zeek` (cảm biến) vs `SIEM` vs `SOC`. | 1 phút: giải thích lý do tách bạch UNSW-NB15 (42 cột tham chiếu) khỏi pipeline Zeek (`conn.log`). |
| 3 | Kiến trúc hệ thống SENTINEL LAB (V12) | 4 chế độ tách biệt (`Dataset`, `Synthetic Replay`, `Snapshot`, `Live Continuous`) + **V12 Web Mixed-Traffic AI** trên `/automated-lab`; ranh giới `Zero-Leakage` Red Team (`EXECUTION OFF`) -> Zeek -> Blue AI -> SQLite `Journal` -> SOC Triage (`Unclassified`). | Sơ đồ khối đầu-cuối `Red/Host-only -> Zeek 8.0.11 -> FastAPI -> Next.js SOC`. | 1 phút 30 giây: nhấn mạnh nguyên tắc Red Team chỉ lập kế hoạch/xen kẽ lưu lượng, không bao giờ gửi nhãn cho Blue Team AI. |
| 4 | Chiến lược dữ liệu & Truy xuất nguồn gốc (`DA005-IoT23-V11.6`) | `395.773` flow sạch trên `22` capture / `14` host chủ thể tách biệt hoàn toàn: `TRAIN 287.767`, `VALIDATION 65.203`, `TEST 42.803`; 5 lớp `iot23-behavior-v2-train-min25`; `0` trùng UID / 5-tuple / subject IP xuyên split. | Bảng phân bố 5 lớp; ghi chú **đính chính V11-7a**: `honeypot-5-1` (`1.374`) từng là V3 `TEST`, `malware-44-1` (`237`) từng là V3 `TRAIN`; `39-1 + 49-1` (`41.192`) chưa từng quan sát trước V11-6. | 1 phút: thể hiện kỷ luật khoa học, công khai cả phần lịch sử dữ liệu để không thổi phồng đánh giá độc lập. |
| 5 | Thiết kế mô hình & Khóa lựa chọn trước TEST | So sánh `48` tổ hợp V11-7 (16 cấu hình schema, họ HGB và trọng số `alpha` × 3 kiến trúc, theo [khóa lựa chọn](../reports/v11_7_selection_lock.json)), khóa artifact & tham số tại `LOCK_SHA256 = 16dd9c3b...` (commit `edb1c6de`) trước khi mở TEST; phân biệt rạch ròi **Binary Macro F1** và **Multiclass Macro F1**. | So sánh 2 ứng viên V11-7: `v11_7_direct` (`flow_v1`, 9 cột, winner VAL) vs `v11_7_two_stage` (`flow_behavioral_v4`, 15 cột). | 1 phút: giải thích tại sao `Weighted F1` (~`0,99`) dễ gây ngộ nhận khi lớp `Port Scan` chiếm đa số, nên phải báo song song `Macro F1`, `per-class F1`, `benign FPR` và `Unknown`. |
| 6 | Kết quả định lượng ngoại tuyến (`V11-7`) | Đối chiếu `Frozen v1/v2`, `V11-2`, `V11-6`, `V11-7` trên `TEST-all (42.803)` và `39-1 + 49-1 (41.192)`: `v11_7_binary` đạt Binary `Macro F1 = 0,9672`; `v11_7_direct` đạt Multiclass `Macro F1 = 0,3928` (`39-1+49-1: 0,5457`), `Attack Recall = 100%`, `FPR = 28,07%`; `v11_7_two_stage` đạt `Macro F1 = 0,4881` (`39-1+49-1: 0,5739`), `FPR = 5,57%`, `C&C Recall = 55,0%`. | Bảng chỉ số đầy đủ `Binary` vs `Multiclass`, ma trận nhầm lẫn và reload parity `1e-12`. | 1 phút 30 giây: chỉ ra sự đánh đổi rõ rệt: `direct` bắt tấn công nhạy hơn (`100%`), còn `two_stage` giảm mạnh cảnh báo nhầm và nâng `C&C F1` (`0,1069 -> 0,4444`). |
| 7 | Khắc phục Domain Shift trên VMware Host-only | Hai bước gốc rễ: (1) Sửa `redef ignore_checksums = T;` trên Zeek `8.0.11` khắc phục lỗi TCP/UDP offload của virtual NIC; (2) Bổ sung `29` flow hiệu chuẩn vô hại VMware vào `TRAIN` (không chạm tập giữ kín `28` flow). Giảm FP ngoài `TRAIN` từ `21/28` (`v11_6 direct`) và `16/28` (`v1`) xuống **`0/28`**. | Bảng `0/16` (`heldout-03`) + `0/1` (`live_v11`) + `0/11` (`prior_sessions`) + **`0/2`** mỗi mô hình trên live VMware Zeek `8.0.11`. | 1 phút: nhấn mạnh `0/28` và `0/2` là minh chứng giảm cảnh báo nhầm trên nền bình thường, **chưa phải** bằng chứng Attack Recall trực tiếp (`G6`). |
| 8 | Đánh giá hỗn hợp 4 luồng & Phân tích gốc rễ `DoS/DDoS` | Tổng hợp 4 luồng V11-8: Track A (`FixtureService tcp/80` bị gắn `DoS/DDoS` do `0` HTTP trong calibration vs `14.402` DoS port `80` ở `TRAIN`); Track B (hỗn hợp công khai ngoài `TRAIN`: `two_stage` `Benign FPR = 0%`, `Attack Recall = 100%`); Track C (`28` VMware + `14` công khai); Track D (live VMware benign). | Bằng chứng `DoS 17-1`: **`7.040/7.040` (100%)** phát hiện nhị phân (`0` bỏ sót thành Normal), nhưng `7.039` IP đích trên port `52869` giống `Port Scan` ở cấp đơn flow -> `DoS F1 = 0,0`. | 1 phút 30 giây: giải thích quyết định khoa học **không retrain/tune rò rỉ** trên `17-1` và định hướng đặc trưng ngữ cảnh đa luồng cho giai đoạn sau. |
| 9 | Demo trực tiếp 1: V12 Mixed-Traffic AI (`/automated-lab`) | Trình diễn chọn chiến lược Red Team (`ucb1`/`random`), chọn model `v11_7_direct` hoặc `v11_7_two_stage`, chọn nguồn có provenance, theo dõi SSE realtime, SOC triage `Unclassified`, xuất JSON kiểm băm SHA-256; giới thiệu fallback V10 `Synthetic Replay` khi thiếu artifact riêng. | Ảnh [v12-mixed-ai-demo.png](figures/v12-mixed-ai-demo.png); số liệu Chrome E2E: `direct` (`18` flow, `0/16` FP, `2/2` TP, `7,77 ms`), `two_stage` (`12` flow, `0/10` FP, `2/2` TP, `9,26 ms`), `delta = 0,0`. | 2 phút: chạy demo web trực tiếp (hoặc đối chiếu số liệu E2E nếu hội đồng không có VM). |
| 10 | Demo trực tiếp 2: Giám sát Live Continuous VMware (`/vmware-session`) | Kiểm tra `Sensor Health` (`HEALTHY`, `Zeek 8.0.11`, reader `/usr/local/sbin/da005-read-zeek-conn` tối thiểu quyền), quy trình 9 bước, V10 `v1` (`0,40`) mặc định / `v2` (`0,15`) opt-in, reload bền vững, STOP và báo cáo JSON. | Ảnh [v12-vmware-session.png](figures/v12-vmware-session.png); tách 3 tầng độ trễ (`inference ~0,1 ms` vs `observed_to_issued ~25–31 ms` vs chu kỳ đóng kết nối Zeek). | 1 phút 30 giây: giải thích sự khác biệt giữa độ trễ suy luận phần mềm và thời gian Zeek flush `conn.log`. |
| 11 | Kiểm thử chất lượng & Ma trận nghiệm thu `G0–G7` | Regression Python (`pytest`), TypeScript / ESLint / Next.js `11/11` routes, Chrome Playwright E2E `7/7` HTTP `200` (`0` lỗi console/page), GitHub Actions CI. Bảng tổng hợp `G0–G7`. | `G3, G4, G5: PASS`; `G0, G1, G2, G7: PARTIAL`; `G6: PENDING_STUDENT_EVIDENCE`. | 1 phút: trình bày minh bạch những gì đã hoàn tất kỹ thuật và phần G6 đang chờ nghiệm thu thực nghiệm. |
| 12 | Giới hạn trung thực, Đóng góp & Hướng phát triển | Ba giới hạn bắt buộc công bố: (1) Chưa có phiên tấn công live VMware có 2 người gắn nhãn độc lập (`G6`); (2) Phân loại subtype `DoS/DDoS` đơn flow xuyên capture; (3) Thiếu lưu lượng HTTP/80 bình thường trong tập hiệu chuẩn VMware. | Kế hoạch hoàn tất G6 (protocol UTC + 2 phiếu mù `annotator_a/b` + `evaluate-session`), thu thập HTTP/80 bình thường và tương quan cửa sổ đích. | 1 phút: kết luận đóng góp thực chất của DA005 và sẵn sàng trả lời phản biện. |

---

Bản cuối dùng đúng mẫu PowerPoint của Khoa, 593,725 × 841,022 mm, và bộ trình chiếu 13 trang. Dưới đây là phương án phác thảo ban đầu.

## Phần B — Phác thảo poster ban đầu (`841 × 1189 mm`, 3 cột)

```text
+---------------------------------------------------------------------------------------------+
| HEADER (Toàn chiều ngang)                                                                   |
| [Logo TDTU]  DA005 — SENTINEL LAB: MINI-SIEM ỨNG DỤNG AI PHÂN TÍCH ZEEK CONN.LOG            |
| Sinh viên: Nguyễn Văn Thiên Bảo (52300179) · Đặng Triệu Vỹ (52300274) | GVHD: Trương Đình Tú |
| GitHub: github.com/tbao4151/DA_CNTT  | Master Plan v1.4 · Nghiên cứu V10–V12 (30/11/2026)  |
+------------------------------+-------------------------------+------------------------------+
| CỘT 1: BÀI TOÁN & KIẾN TRÚC  | CỘT 2: THỰC NGHIỆM & SẢN PHẨM | CỘT 3: NGHIỆM THU & KẾT LUẬN |
|                              |                               |                              |
| 1. Mục tiêu & Câu hỏi RQ1-5  | 4. So sánh mô hình V11-7      | 7. Bảng cổng G0–G7           |
| - Phạm vi Mini-SIEM conn.log | - Binary Macro F1: 0,9672     | - G3/G4/G5: PASS             |
| - Tách UNSW-NB15 (42 cột)    | - Multiclass Macro F1 (42.803):| - G0/G1/G2/G7: PARTIAL       |
|   khỏi pipeline Zeek         |   direct 0,3928 / 2-stg 0,4881| - G6: PENDING_STUDENT_EVID.  |
|                              | - 39-1+49-1: 0,5457 / 0,5739  |                              |
| 2. Kiến trúc Zero-Leakage    | - VMware ngoài TRAIN: 0/28 FP | 8. Kiểm thử & Bảo đảm        |
| - [Sơ đồ khối]:              |   Live Zeek 8.0.11: 0/2 FP    | - Regression pytest + CI     |
|   Red Policy (EXEC OFF)      |                               | - Next.js 11/11 + 7 routes   |
|   -> Zeek 8.0.11 (local)     | 5. Phân tích gốc rễ DoS 17-1  | - Chrome E2E, reload, STOP,  |
|   -> Reader tối thiểu quyền  | - 7.040/7.040 bắt nhị phân    |   SHA-256 journal integrity  |
|   -> Blue AI (.skops / JSON) | - Lệch cấu trúc 7.039 dst IP  |                              |
|   -> SQLite Journal + SOC    |   port 52869 -> DoS F1 = 0,0  | 9. Giới hạn & Hướng mở rộng  |
|                              |                               | - Thu thập G6 (2 phiếu mù)   |
| 3. Corpus DA005-IoT23-V11.6  | 6. Ảnh minh họa sản phẩm V12  | - Bổ sung HTTP/80 bình thường|
| - 395.773 flow / 22 capture  | [Hình 1: v12-mixed-ai-demo]   | - Đặc trưng đa luồng DoS     |
| - 14 host tách biệt          |   /automated-lab Dual-AI E2E  |                              |
| - Provenance V11-7a công khai| [Hình 2: v12-vmware-session]  | 10. Tài liệu tham khảo       |
|   (41.192 flow 39-1+49-1     |   /vmware-session Zeek 8.0.11 | - NIST SP 800-92, MITRE SOC, |
|   chưa quan sát trước V11-6) |   Sensor Health & JSON export |   Zeek conn.log, IoT-23, UNSW|
+------------------------------+-------------------------------+------------------------------+
```

### Quy chuẩn trình bày khi dựng Slide và Poster thực tế
- Giữ ranh giới trung thực giữa **Binary Macro F1** (`0,9672`) và **Multiclass Macro F1** (`0,3928` / `0,4881` trên TEST-all; `0,5457` / `0,5739` trên `39-1 + 49-1`), không hoán đổi với `Weighted F1`.
- Luôn chú thích rõ dưới số liệu `0/28` và `0/2` VMware: đây là kết quả trên lưu lượng bình thường; `Attack Recall` trên tấn công live VMware vẫn là `PENDING_STUDENT_EVIDENCE (G6)`.
- Chỉ dùng hai ảnh đã lọc thông tin nhạy cảm [v12-mixed-ai-demo.png](figures/v12-mixed-ai-demo.png) và [v12-vmware-session.png](figures/v12-vmware-session.png), không chụp IP riêng tư hay thông tin xác thực máy lab.
