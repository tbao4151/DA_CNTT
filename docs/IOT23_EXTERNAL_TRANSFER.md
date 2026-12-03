# Kiểm định chuyển miền trên capture IoT-23 8-1

Thiết kế được khóa ở checkpoint `b1b6c31` trước khi tính điểm trên capture 8-1. Đơn vị phân tích là một kết nối. Tập huấn luyện có 32 flow Attack trong 4.663 flow, validation có 16 trong 3.661. Bộ so sánh dùng toàn bộ 10.403 dòng của một capture mới, với 8.222 dòng C&C và 2.181 dòng Benign theo nhãn của tác giả. Hai địa chỉ nguồn xuất hiện cả trong corpus cũ và capture này. Phép kiểm tra timestamp và 5-tuple ghi nhận 0 dòng trùng giữa hai corpus. Tính độc lập ở cấp thiết bị chưa được xác minh. [Nguồn dữ liệu và phân bố nhãn](https://www.stratosphereips.org/datasets-iot23)

## Dữ liệu và tiền xử lý

Nguồn là tệp `bro/conn.log.labeled` thuộc CTU-IoT-Malware-Capture-8-1. Hồ sơ gốc ghi tác giả Stratosphere Laboratory, DOI 10.5281/zenodo.4743746 và giấy phép CC BY 4.0. SHA-256 của nguồn, log sau chuyển đổi, manifest và model có trong báo cáo. Parser tách 21 trường Zeek và hai trường nhãn, kiểm tra UID duy nhất, đối chiếu số dòng và ánh xạ nhãn theo UID. Chỉ hai nhãn Benign và Malicious được chấp nhận. Cả 10.403 dòng đều qua chuyển đổi. Toàn bộ giá trị service bị thiếu. Có 6.185 dòng thiếu duration và cùng số dòng thiếu cho mỗi trường orig_bytes, resp_bytes. Các phép biến đổi cho classifier được fit trên TRAIN. [Báo cáo tổng hợp](../reports/iot23_external_transfer_20261129.json)

Ví dụ minh họa schema bằng một dòng rút gọn do nhóm dựng. Với `uid=EXAMPLE, proto=tcp, id.resp_p=443, service=-, resp_pkts=0, label=Benign`, UID dùng để ghép chứng cứ, port đích là 443, service thiếu và số gói phản hồi được đo bằng 0. Bộ chấm nhận chín đặc trưng Zeek v1 trong Master Plan. Nhãn được giữ ở evaluator.

## Kết quả theo ngưỡng đã khóa

| Phương pháp | Ngưỡng | TP | FP | TN | FN | F1 | Average precision |
|---|---:|---:|---:|---:|---:|---:|---:|
| TCP có resp_pkts bằng 0 | Quy tắc nhị phân | 8.222 | 0 | 2.181 | 0 | 1,0000 | 1,0000 |
| Logistic Regression v1 | 0,40 | 8.222 | 2 | 2.179 | 0 | 0,9999 | 0,9981 |
| Random Forest | 0,60 | 0 | 1 | 2.180 | 8.222 | 0,0000 | 0,9994 |

Trong capture này, điều kiện TCP không có gói phản hồi trùng hoàn toàn với nhãn C&C. Quy tắc đạt F1 0,8966 trên validation. Forest xếp hạng tốt trên 8-1 nhưng cả 8.222 flow C&C đều nằm dưới ngưỡng. Chênh lệch F1 giữa validation, TEST cũ và capture 8-1 cho thấy kết quả phụ thuộc mạnh vào kịch bản và tỷ lệ lớp. Giữ artifact triển khai hiện tại. Một capture chưa đủ để ước lượng sai số giữa thiết bị, chất lượng trên VMware hoặc chọn model vận hành. Các khoảng Wilson trong JSON chỉ mô tả tỷ lệ theo flow.

## Tái lập

Chạy với corpus và tệp nguồn nằm ngoài Git. Chương trình chỉ xuất số liệu tổng hợp ra stdout. So sánh hash và các confusion matrix với báo cáo đi kèm.

```powershell
.\.venv\Scripts\python.exe scripts/evaluate_iot23_transfer.py --corpus <private-IoT23-corpus> --external <8-1-conn.log.labeled>
```
