# DA005 — Sentinel Lab V12, hồ sơ cuối kỳ

Hồ sơ V12-RC-H4 ngày 04/12/2026 gồm báo cáo, slide, poster, checklist và biên bản kiểm chứng. Hai tài liệu trong thư mục Ho-so đi kèm bên ngoài ZIP. Trong mỗi ZIP, trường `Source commit` ở `VERSION.txt` xác định checkout đã cung cấp mã nguồn. Trường `Dossier version` định danh lần biên tập tài liệu. Trường `Documentation commit` xác định phiên bản của năm hướng dẫn Markdown đã hiệu chỉnh cho gói nộp. Bộ H4 dùng source `84a25182b6fc54fa060545433418cfbf0dc6c8f3`. [Hồ sơ trên main](https://github.com/tbao4151/DA_CNTT/tree/main/BAO_CAO) · [Mốc phần mềm RC](https://github.com/tbao4151/DA_CNTT/commit/85ae897df128464a9a39a5588051c804f10b4100)

## Mở hồ sơ và chạy demo

| Thư mục trong ZIP | Nội dung |
|---|---|
| Bao-cao | Báo cáo học thuật năm chương, bản Word và PDF đầy đủ |
| Bao-ve | Bộ 13 slide với ghi chú trình bày và poster theo mẫu Khoa, mỗi loại có PowerPoint và PDF |
| San-pham | Mã FastAPI, Next.js, Streamlit, công cụ G6, cấu hình mẫu, báo cáo JSON và hình sản phẩm |
| Hanh-chinh | Hướng dẫn nộp, vị trí bổ sung bản scan kế hoạch thực hiện có chữ ký |
| Khong-dua-vao-goi | Danh mục các loại dữ liệu, khóa và artifact quản lý riêng |

Làm theo `readme.txt` tại gốc gói để chạy FastAPI và Next.js trên loopback. Trong giao diện `/automated-lab`, V10 Synthetic Replay chạy với fixture đi kèm. Mixed AI V12 cần artifact V11-7, selection lock và corpus khớp SHA-256. Trang `/vmware-session` dùng profile riêng của lab sau khi kiểm tra Host-only. Dataset Mode cần CSV UNSW chính thức và mô hình tin cậy để suy luận.

## Giới hạn kết quả

Bản RC ngày 03/12 dùng sáu mô-đun kiểm thử công khai trong `San-pham/tests`. Sau khi cài môi trường chạy lệnh `python -m pytest -q tests` tại `San-pham`. Thiết kế loại bỏ cổng và kết quả theo capture có trong hai tệp `reports/v11_rc_subtype_*.json`. Gói dùng ứng viên phát hành của phần mềm, còn mô hình suy luận vẫn dùng các artifact cũ đã khóa.

Corpus IoT-23 có 395.773 flow sạch. Trên 42.803 flow đã khảo sát, macro F1 nhị phân là 0,9672 và macro F1 đa lớp lần lượt là 0,3928 (Direct) và 0,4881 (Two-Stage). Hai phiên replay trên web tái lập 2/2 phát hiện ở mỗi phiên. Hai phiên lành tính V11-8 có 0/2 ứng viên mỗi mô hình. Hai phiên hiệu chuẩn G6 có 9 flow, còn thiếu nhãn A/B độc lập. Attack Recall live và độ trễ sự kiện đến cảnh báo chưa xác định.

G3, G4 và G5 đạt. G0, G1, G2 và G7 hoàn thành một phần. G6 giữ `PENDING_STUDENT_EVIDENCE`. Kết quả kiểm tra cuối kỳ ở `reports/final_submission_verification.json`. Quy trình nghiệm thu ở `docs/DA005_G6_OPERATOR_WORKSHEET.md`.

## Bổ sung bản scan và kiểm tra gói

Tên ZIP theo hướng dẫn Khoa là `52300179_52300274.zip`. Trường `Signed plan PDF included` trong `VERSION.txt` ghi việc đính kèm tệp. Sinh viên và GVHD xác minh chữ ký, điều kiện phản biện và trạng thái nhận bài trên hệ thống.

Khi có bản scan, chạy từ bản checkout Git trên Windows/NTFS. Điền các đường dẫn thực vào lời nhắc và chọn ZIP ở thư mục mới. Giữ giá trị Source commit của bản đã kiểm chứng trong VERSION.txt.

```powershell
$materials = Read-Host 'Thư mục hồ sơ đã giải nén, chứa Bao-cao và Bao-ve'
$scan = Read-Host 'Tệp PDF kế hoạch có chữ ký của GVHD'
$sha = Read-Host 'Source commit trong VERSION.txt'
$docSha = Read-Host 'Documentation commit trong VERSION.txt'
$outputDir = Read-Host 'Thư mục mới lưu ZIP để nộp'
py -3.12 scripts/package_final_submission.py --materials $materials --revision $sha --documentation-revision $docSha --dossier-version V12-RC-H4 --signed-plan $scan --output (Join-Path $outputDir '52300179_52300274.zip')
```

Sau khi giải nén gói mới, so khớp `Hanh-chinh/Ke_hoach_co_chu_ky_GVHD.pdf` với bản scan gốc và kiểm từng tệp theo `SHA256SUMS.txt`. Hướng dẫn theo hệ thống nằm trong `Hanh-chinh/HUONG_DAN_NOP.txt`.

Gói có chữ ký chỉ lưu tại kho nộp riêng của nhóm và gửi qua hệ thống của Khoa. Thư mục công khai trên GitHub dùng bản đã rà soát và có giá trị `Signed plan PDF included: no`.
