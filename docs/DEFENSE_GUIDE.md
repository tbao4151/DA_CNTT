# DA005 — Tài liệu chuẩn bị bảo vệ hội đồng

## Vấn đáp sản phẩm hiện hành V12

**Sentinel Lab giám sát gì trong phiên trực tiếp?** Reader đọc các dòng mới của Zeek `conn.log` trong lab VMware Host-only. Blue Team chấm flow bằng mô hình đã khóa khi có bản ghi, lưu kết quả vào SQLite và hiển thị ứng viên trên `/vmware-session`. Một flow có thể xuất hiện sau khi kết nối đóng. [Kiến trúc và phạm vi độ trễ](DA005_SYSTEM_ARCHITECTURE.md)

**Bằng chứng hiện có cho phép kết luận gì?** G3–G5 xác nhận đường thu thập, suy luận và quản lý chứng cứ. Phiên smoke cuối kỳ dùng v1, chấm một flow và sinh một ứng viên chưa phân xử. Chưa có phiên nghiệm thu với nhãn độc lập để tính Attack Recall live hoặc độ trễ từ sự kiện đến cảnh báo. G6 giữ `PENDING_STUDENT_EVIDENCE`. [Biên bản kiểm tra](../reports/final_submission_verification.json) · [Ma trận nghiệm thu](DA005_ACCEPTANCE_MATRIX.md)

**Có thể trình diễn gì trên máy chấm?** Máy sạch chạy FastAPI và Next.js, sau đó mở V10 Synthetic Replay trong `/automated-lab`. Mixed AI trên cùng trang cần artifact và corpus đã khóa. Trên laptop có cảm biến, mở `/vmware-session` theo quy trình kiểm tra profile. [Hướng dẫn chạy](../readme.txt) · [Runbook](DA005_DEMO_RUNBOOK.md)

## Trình tự demo Dataset Mode (lịch sử)

1. Giới thiệu DA005, Network Flow Logs và lựa chọn dataset UNSW-NB15.
2. Chứng minh train/test chính thức, checksum và phân bố Normal/Attack.
3. Trình bày pipeline AI không đưa `id`, `label`, `attack_cat` vào đầu vào.
4. Mở dashboard: tổng quan dữ liệu, threat hunting, chỉ số mô hình **chỉ sau khi huấn luyện**.
5. Mở alert queue từ xác suất AI, tạo case SOC, cập nhật trạng thái và ghi chú.
6. Nêu giới hạn: offline prototype, không có IP/timestamp trong bộ train/test, chưa phải SIEM/SOC production.

## Vấn đáp Dataset Mode lịch sử

**SIEM vs SOC?** SIEM là hệ thống thu thập/phân tích/cảnh báo sự kiện; SOC là bộ phận và quy trình giám sát, phân tích và ứng phó. Hệ thống nhóm mô phỏng một phần chức năng hai bên.

**Sao không chỉ dùng Accuracy?** Dữ liệu có thể mất cân bằng; luôn xem Attack Precision, Recall, F1, macro-F1 và confusion matrix. Đánh giá trên tập test giữ nguyên.

**Model có học thuộc nhãn không?** `label` và `attack_cat` bị loại trước khi huấn luyện; bước tiền xử lý chỉ fit trên train.

**Dataset Mode lấy dữ liệu từ đâu?** Chế độ này đọc các tệp CSV UNSW-NB15 lịch sử. Bộ train/test thiếu timestamp và IP gốc để dựng dòng thời gian của sự kiện.

**Có thể giải thích quyết định AI?** Random Forest tổng hợp các cây quyết định; các rule bổ trợ không được gọi là AI. Cần bổ sung explainability và kiểm tra false positive/false negative.

**Dữ liệu nguồn có đáng tin không?** Nguồn học thuật UNSW; bản sao tải được kiểm tra checksum SHA-256 đã ghi trong metadata. Giới hạn tính tổng quát hóa sang mạng thực.

## Minh chứng bắt buộc trước nộp cuối kỳ

- Version/commit demo, CI thành công.
- Training reproducible; metrics thật, confusion matrix.
- Script/model có thể chạy bằng một bộ lệnh rõ ràng.
- Kiểm thử tạo và cập nhật case.
- Sơ đồ kiến trúc, giới hạn nghiên cứu, phân công và báo cáo thảo luận với GVHD.

[Hồ sơ nộp](DA005_FINAL_SUBMISSION.md) ghi phiên bản mã nguồn, kết quả đã xác minh và các tài liệu cần sinh viên hoặc GVHD xác nhận.
