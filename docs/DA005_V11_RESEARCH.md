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
