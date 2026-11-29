# Ứng dụng AI trong phân tích nhật ký hệ thống và phát hiện tấn công

**Dự án CNTT · Trường Đại học Tôn Đức Thắng · GVHD Trương Đình Tú**

Hồ sơ kết quả V8, ngày 29/11/2026, đối chiếu Master Plan v1.1.

## Tóm tắt

Nguyên mẫu Mini-SIEM thu liên tục nhật ký kết nối Zeek trên VMware Host-only, chấm điểm từng flow bằng mô hình cục bộ và hiển thị ứng viên cảnh báo kèm bằng chứng trên giao diện SOC. Cửa sổ 60 giây giúp mô hình v2 giảm cảnh báo trên mẫu VMware lành tính đã quan sát. Trên capture IoT-23 mới giữ kín, v2 chỉ phát hiện 5.222 trong 21.222 flow được tác giả bộ dữ liệu gắn nhãn độc hại. Yêu cầu thêm xác nhận bằng mô hình từng flow giảm cảnh báo sai nhưng cũng làm mất phần lớn phát hiện đúng. Kết quả ủng hộ việc giữ v2 ở trạng thái thực nghiệm. Khả năng phát hiện và độ trễ trên **sự kiện an ninh VMware có đối chứng** còn chờ thực nghiệm do sinh viên kiểm soát. [So sánh V8](../reports/zeek_v8_paired_capture_eval.json) · [Tiền kiểm VMware](../reports/vmware_v8_readiness.json)

## Đối tượng nghiên cứu và phương pháp

Đơn vị phân loại là một kết nối do Zeek ghi nhận. Hệ thống dùng giao thức, dịch vụ, thời lượng, số byte và số gói quan sát theo hai hướng. V1 sử dụng thêm hai cổng mạng. V2 thay hai cổng bằng sáu thống kê lịch sử của máy khởi tạo trong 60 giây. UID phục vụ truy vết. Nhãn và kịch bản chỉ nằm ở bộ đánh giá ngoại tuyến. Việc lưu chứng cứ phục vụ phân tích sau phiên tuân theo mục tiêu quản lý log an ninh. [Mô tả conn.log của Zeek](https://docs.zeek.org/en/current/reference/logs/conn.html) · [NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final) · [Kiến trúc DA005](DA005_SYSTEM_ARCHITECTURE.md)

IoT-23 cung cấp log có nhãn do nhóm Stratosphere Laboratory xây dựng. Phần huấn luyện DA005 gồm 4.663 flow, validation gồm 3.661 flow. V2 sử dụng thêm hai phiên nền VMware để thích nghi miền. Tập 4.660 flow từng được xem ở các vòng trước và capture 8-1 đã dùng để phân tích lỗi. Phiên VMware giữ kín 16 flow chỉ có lưu lượng nền. Nhóm báo riêng từng nguồn. [Garcia, Parmisano và Erquiaga, IoT-23 v1.0.0, CC BY 4.0](https://zenodo.org/records/4743746) · [Hồ sơ dữ liệu và benchmark](../reports/zeek_iot23_offline_benchmark_20261129.json)

V8 chọn toàn bộ capture 34-1 theo tính sẵn có và kích thước. Trước khi phân tích nhãn, checkpoint `20440d7` khóa tệp gốc, hai artifact, ngưỡng, sáu phương án và tiêu chí chính. Hai cột nhãn được tách trước khi tạo đặc trưng. Cửa sổ bắt đầu rỗng ở đầu capture và chỉ dùng lịch sử đã quan sát. Kiểm tra thời gian cùng bộ năm trường kết nối cho thấy 0 flow trùng với sáu capture chia tập, Somfy và 8-1. Có một địa chỉ nguồn xuất hiện lại. Kết quả phản ánh khả năng chuyển sang một capture mới, với tính độc lập giữa thiết bị vật lý còn chưa xác minh. [Giao thức đã khóa](../reports/zeek_v8_comparison_protocol.json)

## RQ1 và RQ2 · Hiệu quả offline và vai trò của lịch sử host

Capture 34-1 có **23.145 flow**, gồm **1.923 lành tính** và **21.222 độc hại** theo nhãn công khai. Mỗi dòng dưới đây chấm cùng toàn bộ flow theo cùng thứ tự. AP là Average Precision, cách tính PR-AUC của nghiên cứu.

| Phương án | TP | FP | TN | FN | Precision | Recall | F1 | FPR | AP | ROC-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V1 từng flow, 0,40 | 14.268 | 88 | 1.835 | 6.954 | 0,9939 | 0,6723 | 0,8021 | 0,0458 | 0,9879 | 0,8776 |
| V2 cửa sổ host, 0,15 | 5.222 | 897 | 1.026 | 16.000 | 0,8534 | 0,2461 | 0,3820 | 0,4665 | 0,9114 | 0,2663 |
| Quy tắc TCP có 0 gói phản hồi | 19.579 | 98 | 1.825 | 1.643 | 0,9950 | 0,9226 | 0,9574 | 0,0510 | 0,9890 | 0,9358 |
| V2, ngưỡng 0,25 | 5.214 | 862 | 1.061 | 16.008 | 0,8581 | 0,2457 | 0,3820 | 0,4483 | 0,9114 | 0,2663 |
| V8.1, v2 và v1 cùng vượt ngưỡng | 62 | 88 | 1.835 | 21.160 | 0,4133 | 0,0029 | 0,0058 | 0,0458 | 0,8782 | 0,2109 |
| V2, cửa sổ chỉ chứa flow hiện tại | 19.583 | 111 | 1.812 | 1.639 | 0,9944 | 0,9228 | 0,9572 | 0,0577 | 0,9885 | 0,9238 |

**Phương án V8.1 không đạt tiêu chí định trước.** So với v2, số FP giảm 809 nhưng số FN tăng 5.160. Trên capture có tỷ lệ lớp dương 91,69%, cần đọc AP cùng tỷ lệ nền và ROC-AUC. AP 0,9114 của v2 đi cùng ROC-AUC 0,2663. Khoảng Wilson 95% theo flow cho Recall v2 là 24,03–25,19%, cho FPR là 44,43–48,88%. Các flow cùng máy có tương quan. Khoảng này chỉ mô tả tập đã quan sát và chưa hiệu chỉnh theo cụm host. [Ma trận, độ bất định và thay đổi theo cặp](../reports/zeek_v8_paired_capture_eval.json)

**Cơ chế lan cảnh báo.** Hai kết nối từ cùng host có thể dùng chung lịch sử tới nhiều đích và tỷ lệ mất phản hồi cao dù bản thân chúng có hành vi khác nhau. Trên 8-1 đã khảo sát, v2 có 2.067 FP trong 2.181 flow lành tính. Giữ nguyên trọng số và ngưỡng, chỉ xóa lịch sử của các flow trước, cả 2.067 cảnh báo sai biến mất và vẫn giữ 8.222 TP. Chỉ nâng ngưỡng lên 0,25 giữ nguyên toàn bộ FP. Trên 34-1, phép loại lịch sử loại 786 FP, mất 52 TP cũ và tìm thêm 14.413 TP. Như vậy lịch sử có thể làm điểm của flow tăng hoặc giảm. Phép thử chưa cô lập đóng góp của từng thống kê trong sáu đặc trưng cửa sổ. [Kết quả ablation](../reports/zeek_v8_paired_capture_eval.json)

Quy tắc TCP đơn giản đạt F1 cao nhất trong sáu phương án trên 34-1. Nhãn công khai của IoT-23 được xây dựng với sự hỗ trợ của quy tắc phân tích flow. Kết quả của một quy tắc trên corpus này cần được kiểm chứng lại bằng chứng cứ độc lập trong lab. Với tương quan sự kiện, có thể giữ lịch sử host làm thông tin điều tra, rồi đo số sự kiện bắt được và thời gian tới cảnh báo đầu tiên. Capture có nhãn theo flow chưa cung cấp mẫu số sự kiện độc lập cho phép đo đó. [Phương pháp gắn nhãn IoT-23](https://www.stratosphereips.org/datasets-iot23)

## RQ3 và RQ4 · Chuyển miền và độ trễ vận hành

Trên cùng 16 flow nền VMware giữ kín của V7, v1 có 6 FP, v2 có 0 FP. Trên 14 flow nền live V6, số ứng viên tương ứng là 14 và 0. Với 0/16, cận trên Wilson hai phía 95% của tỷ lệ FP xấp xỉ 19,4%; cùng host còn làm giảm khả năng suy rộng. Ngưỡng của artifact v2 được ghim ở 0,15. [Đánh giá trực tiếp artifact đóng băng](../reports/zeek_v2_frozen_artifact_eval_20261129.json)

V8 chạy hai phiên kiểm tra kỹ thuật riêng qua Chrome. Mỗi phiên ghi được một flow từ lệnh đọc sức khỏe cảm biến qua SSH. Tại v1, flow tạo một ứng viên với thời gian suy luận 0,0859 ms. Tại v2, flow không tạo ứng viên và thời gian suy luận là 0,1280 ms. Trên cả hai journal, chấm lại bằng model live cho sai lệch điểm bằng 0. Hai phiếu gắn nhãn của mỗi phiên đều còn null. Lượt kiểm tra này xác nhận đường thu, suy luận, lưu và xuất chứng cứ. Hiện chưa có ước lượng Recall, FPR hay detection latency của tấn công VMware đã được hai người xác minh. [Bằng chứng live V8](../reports/vmware_v8_readiness.json)

## Nghiệm thu và bàn giao cho hội đồng

G3–G5 có bằng chứng vận hành. G0 còn chờ xác nhận phạm vi của nhóm/GVHD. G1 và G2 còn thiếu bộ đo VMware đa phiên có nhãn độc lập. G6 ở trạng thái **PENDING_STUDENT_EVIDENCE**. G7 còn mở đến khi có hồ sơ thực nghiệm và phần xác nhận cuối của nhóm. Các bài kiểm thử dùng fixture kiểm tra hành vi phần mềm, bao gồm trường hợp không thể đo latency hoặc từ chối chứng cứ sai hash. [Ma trận nghiệm thu](DA005_ACCEPTANCE_MATRIX.md)

Khi bổ sung G6, báo riêng mỗi phiên calibration và acceptance. Cho từng model, ghi số flow mỗi lớp, ma trận nhầm lẫn, Precision, Recall, F1, FPR, AP, ROC-AUC và khoảng bất định. Cho phiên live, ghi số sự kiện độc lập, số sự kiện có TP liên kết, số sự kiện chưa phát hiện, thời gian suy luận và độ trễ tới cảnh báo liên kết đầu tiên. Nêu rõ những trường hợp chưa xác định. Hai người gắn nhãn khóa phiếu riêng và cùng giải quyết bất đồng có dẫn chứng. Nhóm và GVHD điền tên, phân công thực tế, người xác nhận và ngày nghiệm thu vào hồ sơ nộp. [Phiếu thao tác G6](DA005_G6_OPERATOR_WORKSHEET.md) · [Quy trình demo](DA005_DEMO_RUNBOOK.md)
