# DA005 — Sentinel Lab

Hồ sơ công khai **V12-RC-H1**, ngày 03/12/2026, của đề tài *Ứng dụng AI trong phân tích nhật ký hệ thống và phát hiện tấn công*. Mở PDF để đọc hoặc trình chiếu. Dùng tệp Word và PowerPoint tương ứng để biên tập. [Phiên bản](VERSION.txt) · [Source đóng gói](https://github.com/tbao4151/DA_CNTT/commit/84a25182b6fc54fa060545433418cfbf0dc6c8f3) · [Phần mềm RC đã kiểm thử](https://github.com/tbao4151/DA_CNTT/commit/85ae897df128464a9a39a5588051c804f10b4100) · [Hướng dẫn demo](../docs/DA005_DEMO_RUNBOOK.md)

| Tài liệu | Bản chỉnh sửa | Bản đọc hoặc tải |
|---|---|---|
| Báo cáo 5 chương | [Word](Bao-cao/DA005_BAO_CAO_CUOI_KY_2026.docx) | [PDF](Bao-cao/DA005_BAO_CAO_CUOI_KY_2026.pdf) |
| Bảo vệ, 13 slide có ghi chú | [PowerPoint](Bao-ve/DA005_BAO_VE_2026.pptx) | [PDF](Bao-ve/DA005_BAO_VE_2026.pdf) |
| Poster, 1 trang theo mẫu Khoa | [PowerPoint](Bao-ve/DA005_POSTER_2026.pptx) | [PDF](Bao-ve/DA005_POSTER_2026.pdf) |
| Gói công khai gồm mã nguồn, tài liệu và hướng dẫn | [SHA của ZIP](Goi-nop/52300179_52300274.zip.sha256) | [Tải ZIP, 323 tệp](Goi-nop/52300179_52300274.zip) |

## Thay đổi từ RC

| Thống kê | RC | H1 |
|---|---:|---:|
| Trang báo cáo | 64 | 72 |
| Từ theo Microsoft Word, toàn tài liệu | 17.813 | 20.284 |
| Bảng, gồm bảng chữ viết tắt | 27 | 27 |
| Hình có số và chú thích | 11 | 22 |

Hai logo bìa được tính riêng. Chương 1–2 làm rõ đơn vị quan sát, điều kiện đo độ trễ, cửa sổ theo host, rò rỉ dữ liệu và mẫu số của từng chỉ số. Chương 3 giải thích phản hồi API khi START đồng thời hoặc thiếu artifact, cách STOP chờ ghi journal và phạm vi khôi phục theo tab. Hình 3.4–3.7 được chụp trên Chrome cục bộ ngày 03/12. Hình 4.6 là ảnh đã lưu của phiên VMware RC, đối chiếu với bản xuất xác nhận STOP. [Nguồn ảnh, mã băm ảnh nhúng và vùng cắt](../reports/v12_academic_dossier_verification.json)

Chương 4 bổ sung sáu biểu đồ từ JSON. Khi bỏ đặc trưng cổng ở tầng subtype, Macro F1 gộp tăng từ 0,4094 lên 0,4153 nhưng trung bình theo capture giảm từ 0,4680 xuống 0,4228. Tiêu chí đã khóa yêu cầu cải thiện ở cả hai phép tính. Chương 5, slide và poster cùng ghi nhận quyết định giữ mô hình hiện hành. V1 là mặc định. V2 và V11-7 cần bật riêng. [Protocol](../reports/v11_rc_subtype_protocol.json) · [Benchmark](../reports/v11_rc_subtype_benchmark.json)

Danh mục tham khảo bổ sung nguồn của UCB1 và khoảng Wilson cùng ba mục tài liệu scikit-learn cho HGB, hồi quy logistic và các chỉ số đánh giá. Nguồn của Zeek, IoT-23, UNSW-NB15, quản lý log và Random Forest đã được đối chiếu với tài liệu gốc. Hai tài liệu học phần được phân biệt bằng 2026a và 2026b.

## Kiểm chứng và nghiệm thu

Word và PowerPoint xuất ba PDF. Đã dựng lại ba mục lục/danh mục, kiểm 95 đích liên kết nội bộ, render 72 trang báo cáo, 13 slide và poster. Đã đối chiếu khổ A4, lề, kiểu chữ thân bài và kích thước poster với mẫu hiện có của Khoa, so khớp 719 ô bảng với bản RC và 246 ô số với các JSON nguồn. [Biên bản H1](../reports/v12_academic_dossier_verification.json)

13 kiểm thử có trọng tâm trong repository và 95 kiểm thử từ source giải nén đều đạt, mỗi lượt có 4 cảnh báo thư viện. Lượt trên ZIP dùng môi trường Python hiện có của máy kiểm chứng. Replay mới dùng Direct/UCB1 ghi 18 flow, 2 ứng viên, 1 lượt triage, journal PASS và sai lệch chấm lại bằng 0. Hai phiên hiệu chuẩn G6 có 5 và 4 flow. Attack Recall live và độ trễ sự kiện–cảnh báo độc lập chưa xác định. [Bằng chứng RC](../reports/v12_rc_verification.json) · [CI của repository](https://github.com/tbao4151/DA_CNTT/actions)

| Cổng | Trạng thái | Phạm vi |
|---|---|---|
| G0 | PARTIAL | Đã khóa kế hoạch, chờ xác nhận nhóm và GVHD |
| G1 | PARTIAL | Có manifest và phân hoạch corpus, nhãn lab độc lập còn thiếu |
| G2 | PARTIAL | Đã đánh giá offline, khả năng khái quát sang capture mới còn mở |
| G3 | PASS | Thu nhận tăng dần trong lab đã kiểm chứng |
| G4 | PASS | Suy luận và lưu ứng viên gắn chứng cứ |
| G5 | PASS | Triage, tải lại và xuất báo cáo qua giao diện |
| G6 | PENDING_STUDENT_EVIDENCE | Chưa có phiên acceptance và hai phiếu đánh giá độc lập hoàn chỉnh |
| G7 | PARTIAL | Có hồi quy và gói trình diễn, còn điều kiện nghiệm thu của học phần |

Định nghĩa và bằng chứng từng cổng nằm trong [ma trận nghiệm thu](../docs/DA005_ACCEPTANCE_MATRIX.md).

## Kiểm tra tệp

Trên bản clone chứa commit source ghi trong VERSION.txt, chạy lệnh dưới đây từ gốc repository. Công cụ đối chiếu tài liệu trong và ngoài ZIP, CRC, manifest và mã nguồn trong Git. [SHA-256 của toàn bộ tệp công khai, trừ chính manifest](SHA256SUMS.txt)

```powershell
python scripts/verify_public_dossier.py
```

ZIP công khai có 18.144.820 byte, SHA-256 `f054c63f3b6f6c5a97ca2bcb26aa08c353b9ded77917f8041a426ace937992b0`.

| Tài liệu | SHA-256 |
|---|---|
| DA005_BAO_CAO_CUOI_KY_2026.docx | `7a63921e568104ef0ac662369966331bdb2e0e3d376765c328f31963b3e7c236` |
| DA005_BAO_CAO_CUOI_KY_2026.pdf | `ee9e208337ce2c940bf466e68cf073ee7d0fc57c9ecdd5b3bf3665ad5e6bc882` |
| DA005_BAO_VE_2026.pdf | `6252f69619110c1417e3ec654d26f53c588d3bbcd2c7ca69478c2d455c10a9af` |
| DA005_BAO_VE_2026.pptx | `06dd51df0e299bfd2db50d2bea86c4e0c0a93b6b2218ccb0c9b37b61e690c396` |
| DA005_POSTER_2026.pdf | `5072e4fe00b13e299251228fd0bb2e7c28f0b574ed0c52d7d661ba4a17a5b5dd` |
| DA005_POSTER_2026.pptx | `60e3c19c5e47ac4d0fdb985e48acd79cfe2db58982939654edf5a811e63da285` |

Bản ký và hồ sơ cá nhân, phiếu gắn nhãn, log thô, PCAP, SQLite, cấu hình riêng, model riêng và biên nhận Turnitin/ELIT thuộc kho riêng của nhóm. Bìa công khai ghi tác giả và GVHD của đề tài. Nhóm và GVHD xác nhận điều kiện phản biện, hoàn tất scan và nộp qua tài khoản trường. Tỷ lệ Turnitin chờ kết quả thực tế. [Hướng dẫn chuẩn bị bản nộp riêng](../docs/DA005_FINAL_SUBMISSION.md)
