# DA005 — KẾ HOẠCH TỔNG THỂ NGHIÊN CỨU VÀ PHÁT TRIỂN

**Đề tài:** Ứng dụng AI trong phân tích nhật ký hệ thống và phát hiện tấn công  
**Tên sản phẩm đề xuất:** SENTINEL LAB — AI-Powered Mini-SIEM & SOC Cybersecurity Platform  
**Phiên bản:** 1.4 | **Ngày cập nhật:** 30/11/2026
**Học phần:** Dự án CNTT — Trường Đại học Tôn Đức Thắng  
**GVHD:** Trương Đình Tú | **Nhóm:** 2 sinh viên  
**Repository:** https://github.com/tbao4151/DA_CNTT  
**Trạng thái:** Đề xuất nghiên cứu và kế hoạch triển khai; các nội dung đề xuất cần được xác nhận trong quá trình hướng dẫn.

---

## 0. Mục đích tài liệu

Tài liệu xác lập mục tiêu nghiên cứu, phạm vi, kiến trúc, phương pháp thực nghiệm, kế hoạch triển khai và tiêu chí đánh giá của DA005. Đây là cơ sở thống nhất để theo dõi tiến độ và đánh giá mức độ đáp ứng đề tài. Kết quả thực nghiệm được phân biệt với mục tiêu dự kiến; mọi thay đổi về phạm vi và tiêu chí đánh giá được quản lý theo phiên bản.

## 1. Cơ sở và lý do lựa chọn hướng nghiên cứu

### 1.1. Cơ sở xác định phạm vi

Nghiên cứu tập trung vào quản lý thông tin và sự kiện an ninh (SIEM), vận hành an ninh (SOC), giám sát mạng và phát hiện xâm nhập dựa trên học máy. Phạm vi ban đầu gồm xác định nguồn nhật ký phù hợp, khảo sát bộ dữ liệu chuẩn, phân tích cấu trúc bản ghi và đánh giá chất lượng dữ liệu. Các kết quả khảo sát là cơ sở lựa chọn phương pháp và thiết kế hệ thống.

### 1.2. Bài toán nghiên cứu

Nhật ký an ninh mạng thường có khối lượng lớn, phân bố lớp mất cân bằng và hành vi thay đổi theo môi trường. Phân tích thủ công tốn thời gian; các quy tắc đơn giản có thể bỏ sót hoặc cảnh báo nhầm. Cần đánh giá liệu mô hình học máy có thể khai thác đặc trưng nhật ký mạng và ngữ cảnh thời gian để hỗ trợ nhận diện hành vi tấn công, đồng thời cung cấp chứng cứ hữu ích cho người vận hành.

### 1.3. Định vị sản phẩm

DA005 là nguyên mẫu **Mini-SIEM ứng dụng AI, tập trung vào Network Connection Logs, tích hợp giao diện mô phỏng quy trình SOC**. Không tuyên bố xây dựng SIEM đa nguồn cấp doanh nghiệp hoặc SOC hoàn chỉnh.

SIEM cung cấp năng lực quản lý, tìm kiếm, tương quan và phân tích sự kiện. SOC là chức năng vận hành gồm con người, quy trình và công nghệ; dashboard chỉ là công cụ hỗ trợ SOC. Zeek là cảm biến/công cụ phân tích mạng, không phải dataset hay bản thân mô hình AI.

## 2. Mục tiêu nghiên cứu

### 2.1. Mục tiêu tổng quát

Xây dựng hệ thống Mini-SIEM có khả năng tự động tiếp nhận, chuẩn hóa và phân tích nhật ký mạng do Zeek tạo ra từ lưu lượng thực tế, ứng dụng Machine Learning để nhận diện hành vi có dấu hiệu tấn công, tự động phát cảnh báo và hỗ trợ điều tra sự kiện qua giao diện SOC; đánh giá hiệu quả phát hiện và độ trễ bằng dữ liệu chuẩn và thực nghiệm độc lập trong phòng lab được cấp phép.

### 2.2. Mục tiêu cụ thể

1. Nghiên cứu SIEM, SOC, quản lý nhật ký, Network Security Monitoring và các phương pháp IDS dựa trên ML.
2. Chọn `conn.log` làm nguồn chính; lập data dictionary, quy tắc chuẩn hóa, kiểm tra chất lượng và truy xuất nguồn gốc dữ liệu.
3. Xây dựng baseline trên dữ liệu chuẩn, đánh giá giới hạn của từng đặc trưng và cải thiện mô hình dựa trên kết quả thực nghiệm.
4. Tự động tiếp nhận nhật ký mới từ Zeek, xử lý tăng dần và suy luận không cần nhập log thủ công.
5. Tương quan sự kiện theo thời gian và xây dựng cảnh báo kèm bằng chứng, tránh nhân bản và tránh rò rỉ nhãn.
6. Tích hợp FastAPI và Next.js để giám sát, tìm kiếm, quản lý cảnh báo, điều tra, báo cáo và quản lý phiên.
7. Kiểm chứng trong VMware Host-only bằng lưu lượng bình thường và các thực nghiệm an ninh được nhóm/GVHD cho phép, có ground truth độc lập.
8. Đo Precision, Recall, F1, FPR, PR-AUC và độ trễ từ sự kiện tới cảnh báo; nêu rõ giới hạn.
9. Cung cấp quy trình demo tái lập, tài liệu kỹ thuật, mã nguồn và báo cáo khoa học.
10. V11 (định hướng mở rộng): xây dựng corpus Zeek với hơn 100.000 flow TRAIN hợp lệ, không trùng lặp; tăng đa dạng nhãn hành vi và đánh giá phân loại đa lớp trên các capture độc lập.
11. V11 (định hướng mở rộng): tự động điều phối tương tác mô phỏng vô hại và lưu lượng bình thường trên dịch vụ thử nghiệm chuyên dụng; Blue Team suy luận độc lập trên log được sinh thực tế, hiển thị loại hành vi dự đoán, độ tin cậy và cảnh báo có chứng cứ.

### 2.3. Nguyên tắc thiết kế và đánh giá

- Mục tiêu cuối là phát hiện từ **lưu lượng mạng phát sinh thực tế**, không chỉ nạp file log có sẵn. Log là đầu vào hợp lệ và bắt buộc của đề tài; điều quan trọng là nguồn gốc, tính tự động và sự độc lập của phép thử.
- AI phải thực sự suy luận trên đặc trưng đầu vào. Không gán nhãn trước cho Blue Team, không dùng kết quả từ bộ điều phối thực nghiệm để làm tín hiệu dự đoán.
- Một lần bấm START có thể khởi động giám sát và thu thập; việc thực hiện thí nghiệm an ninh do người có thẩm quyền kiểm soát riêng. Không thiết kế AI tự động khai thác mục tiêu hoặc tự mở rộng phạm vi kiểm thử.
- Cảnh báo tự động là nghi vấn do hệ thống phát hiện, không đồng nghĩa sự cố đã được chuyên viên xác nhận.
- Mức độ hoàn thành được xác định bằng kết quả thực nghiệm và tiêu chí nghiệm thu; chất lượng giao diện, số lượng kiểm thử hoặc Recall riêng lẻ không đủ để kết luận hiệu quả phát hiện.

## 3. Phạm vi và thứ tự ưu tiên

| Mức | Phạm vi |
|---|---|
| P0 — Bắt buộc | Zeek conn.log, chất lượng dữ liệu, AI detection, tiếp nhận log mới, cảnh báo, chứng cứ, đánh giá độc lập, demo thực tế |
| P1 — Quan trọng | Tương quan theo thời gian, phân tích lỗi, SOC triage, tìm kiếm, quản lý phiên, báo cáo, độ trễ |
| P2 — Mở rộng | Corpus Zeek quy mô lớn, phân loại đa lớp, điều phối mô phỏng vô hại, nguồn Zeek bổ sung (DNS/HTTP/SSH nếu phù hợp), giải thích mô hình |
| Ngoài phạm vi | SIEM cấp doanh nghiệp, bảo đảm phát hiện mọi loại tấn công, SOC đầy đủ nhân sự/quy trình 24/7, khai thác tự động, malware thực thi, tấn công ngoài lab, phản ứng tự động gây gián đoạn |

Nguồn lực được ưu tiên cho mô hình phát hiện, chất lượng dữ liệu và pipeline xử lý nhật ký; chức năng hỗ trợ SOC và hạ tầng thực nghiệm được triển khai tương ứng với nhu cầu kiểm chứng.

## 4. Kiến trúc đích

```mermaid
flowchart TD
  A[Lưu lượng bình thường trong lab] --> C[VMware Host-only]
  B[Thực nghiệm an ninh có phép do người vận hành kiểm soát] --> C
  C --> D[Zeek Network Monitor]
  D --> E[Ingestion liên tục / checkpoint]
  E --> F[Parse / normalize / validate]
  F --> G[Flow features + correlation theo thời gian]
  G --> H[ML inference + threshold]
  H --> I[Alert engine / dedup / evidence]
  I --> J[FastAPI + storage]
  J --> K[Next.js SOC Dashboard]
  K --> L[Triage thủ công / report]
  B --> M[Ground truth độc lập]
  M --> N[Đánh giá offline sau phiên]
  I --> N
```

Ground truth chỉ được kết hợp ở giai đoạn đánh giá sau khi dự đoán đã được lưu. Không có đường truyền nhãn từ Red Team/ground truth vào model inference.

| Module | Trách nhiệm |
|---|---|
| Lab & Zeek | Quan sát lưu lượng, ghi nhật ký và kiểm chứng trạng thái cảm biến |
| Ingestion | Theo dõi log mới, checkpoint offset, xử lý log rotation, chống trùng, phát hiện gián đoạn |
| Parser/Feature | Kiểm tra schema, giá trị thiếu, chuẩn hóa và sinh đặc trưng có phiên bản |
| Blue Team AI | Nạp artifact tin cậy, suy luận, trả điểm và trạng thái lỗi rõ ràng |
| Alert engine | Áp ngưỡng đã chọn từ validation, tương quan/cảnh báo, lưu provenance |
| SOC backend/UI | Quản lý phiên, trạng thái, alert, analyst triage, báo cáo, kiểm tra toàn vẹn |
| Red Team nghiên cứu | Hiện tại: chọn fixture offline và hồ sơ thực nghiệm. Mục tiêu V11: điều phối mô phỏng vô hại trên dịch vụ giả lập chuyên dụng; không điều khiển khai thác hoặc tấn công tự động |
| Evaluator | Đối chiếu dự đoán với ground truth độc lập, tính chỉ số và giới hạn |

### Chế độ vận hành và thiết kế đánh giá

| Chế độ | Nguồn | Phép kiểm chứng |
|---|---|---|
| Dataset / Offline | Corpus có provenance và nhãn nghiên cứu | Benchmark và truy lỗi trên các phân hoạch đã khóa |
| Synthetic Replay | Fixture được chỉ định và gắn nguồn mô phỏng | Kiểm thử lựa chọn kịch bản, luồng SOC và tính tái lập |
| Snapshot | Một lô log của phiên được phép | Chấm điểm khi lô dữ liệu đã sẵn sàng |
| Live Continuous | Bản ghi mới sinh từ Zeek, đọc tăng dần | Theo dõi ingestion, suy luận tự động, ứng viên vượt ngưỡng và journal |

Red Team AI chọn kịch bản từ danh mục bằng UCB1 hoặc baseline ngẫu nhiên có seed. Người có thẩm quyền kiểm soát hoạt động trong lab. Kết quả chọn kịch bản đi vào hồ sơ thực nghiệm. Blue Team suy luận từ đặc trưng Zeek và lịch sử khả dụng tại thời điểm quan sát. Khi điểm đạt ngưỡng của artifact, hệ thống lưu ứng viên cùng chứng cứ để SOC tra cứu, triage và xuất báo cáo. Một phiên có thể kết thúc với 0 ứng viên.

G6 là thiết kế đánh giá độc lập trên các phiên được cấp phép. Nhãn và sự kiện được đối chiếu sau STOP. Trong khi chờ G6, nhóm tiếp tục hoàn thiện sản phẩm, phân tích dữ liệu công khai và chuẩn bị bản gửi GVHD.

### Định hướng mở rộng V11 và phạm vi đã khảo sát

Corpus V11-6 có 395.773 flow sạch trên 22 capture. V11-7 đã triển khai hai mô hình đa lớp thử nghiệm và V12 đã tích hợp replay vào giao diện. Các mục dưới đây ghi thiết kế nghiên cứu ban đầu. Phép loại bỏ cổng ở tầng subtype được đánh giá trên bốn capture thẩm định từng quan sát. Quyết định chọn mô hình và trạng thái G6 được ghi trong [ma trận nghiệm thu](DA005_ACCEPTANCE_MATRIX.md).

V10 là bản bàn giao ổn định tại `a624b9d7c76186fe20fdde7d99fc9d8c6d2b7bcc`; mã sản phẩm V9-3 tại `394a28375d6d70f92732fe32ce286a6723e1340c`. Giữ nguyên bản đóng gói, hai artifact và profile đã khóa: v1 mặc định 0,40; v2 experimental opt-in 0,15. Không tự promote model mới.

- **Corpus:** hơn 100.000 flow TRAIN duy nhất và hợp lệ (mục tiêu 120.000); VALIDATION và TEST độc lập theo capture/host/session, quy mô dự kiến khoảng 30.000 mỗi tập nếu nguồn hỗ trợ. Ưu tiên log IoT-23 có nhãn; khảo sát nguồn công khai khác sau khi kiểm tra license, schema và provenance. Không dùng UNSW-NB15 thay cho Zeek, không nhân bản mẫu để đạt số lượng. Không gọi tập đã quan sát (như 34-1) là test độc lập mới.
- **Phân loại:** giữ nhãn chi tiết gốc, lập taxonomy có version dựa trên support thực tế (ví dụ Normal, reconnaissance/scan, DoS/DDoS, C&C, file download, brute force hoặc cryptomining nếu nguồn và đặc trưng đủ căn cứ). Xử lý nhãn kết hợp và lớp hiếm. Unknown/Unclassified là trạng thái từ chối phân loại, không mặc nhiên là nhãn thật để train. Không suy diễn các hành vi tầng ứng dụng từ conn.log nếu thiếu chứng cứ.
- **Model:** đối chiếu baseline nhị phân, multiclass trực tiếp và phương án hai tầng; ưu tiên Logistic Regression và Random Forest/boosting phù hợp tài nguyên. Fit preprocessing trên TRAIN; chọn ngưỡng/hiệu chỉnh confidence trên VALIDATION; khóa thiết kế trước TEST. Đo macro F1, per-class precision/recall/F1/support, confusion matrix, benign FPR, coverage khi từ chối phân loại, độ trễ, và domain shift. Model mới chỉ là experimental opt-in sau kiểm chứng artifact và parity.
- **Red Team và lưu lượng nền:** duy trì policy lựa chọn kịch bản hiện có, bổ sung điều phối mô phỏng vô hại trên dịch vụ giả lập chuyên dụng đã duyệt; chỉ dùng tương tác ứng dụng bình thường, dữ liệu giả lập nội bộ hoặc fixture/replay có provenance. Mục tiêu là xen kẽ tương tác bình thường và các phiên mô phỏng an toàn, kiểm chứng log Zeek phát sinh và luồng xử lý. Không xây dựng trình thực thi tấn công, cơ chế khai thác, quét, brute force, gây quá tải, malware, persistence, stealth hoặc gọi lệnh tùy ý. Không tự mở rộng scope, quyền hay thay đổi isolation. Nếu chưa xác nhận môi trường/hoạt động, giới hạn mô phỏng trong fixture ngoại tuyến. Thực nghiệm an ninh thực tế do người có thẩm quyền trực tiếp kiểm soát riêng.
- **SOC:** từ inference thật, lưu score phát hiện, loại hành vi dự đoán nếu được hỗ trợ, confidence có diễn giải, model/version/hash, correlation và evidence. Phân biệt dự đoán, manual triage và ground truth. Không phát cảnh báo dựng sẵn từ sự kiện Red Team.
- **Đánh giá:** tách offline corpus, fixture, live benign, live simulation và authorized security telemetry. Mô phỏng có log thật vẫn không phải bằng chứng phát hiện tấn công thật; G6 giữ PENDING_STUDENT_EVIDENCE cho đến khi đủ hồ sơ acceptance và nhãn độc lập. Không thay đổi tiêu chí G0–G7 đã khóa của V10.

Mục tiêu V11 là đề xuất của nhóm ngày 30/11/2026, chưa có phê duyệt GVHD hoặc bằng chứng G6 live. Nhánh tích hợp đã có bằng chứng nghiên cứu ngoại tuyến và đối chứng live benign V11-7/V11-8 ([báo cáo V11-8](DA005_V11_8_FINAL_INTEGRATION.md)); vẫn bảo toàn bản ổn định V10 làm mặc định và giữ nguyên tiêu chí G0–G7.

### Tích hợp sản phẩm Web và đóng gói bàn giao V12

Ở phiên bản **V12**, quy trình nghiên cứu đánh giá hỗn hợp AI đa lớp (Red Team policy `ucb1`/`random` -> Zeek `conn.log` -> Blue Team `.skops` khóa `V11-7 direct` hoặc `V11-7 two_stage` -> SQLite `Journal` -> SOC triage `Unclassified` -> xuất JSON xác minh SHA-256) được tích hợp trực tiếp vào giao diện web `/automated-lab` qua API `/api/v1/mixed-ai-sessions`, đặt song song cùng chế độ dự phòng `V10 Synthetic Replay` và giữ nguyên trang giám sát VMware live `/vmware-session`. Thiết kế giữ ranh giới fail-closed khi thiếu artifact riêng, tuyệt đối không rò rỉ nhãn Red sang Blue AI, và phân tách rõ chỉ số trên hỗn hợp lưu lượng có provenance với bằng chứng tấn công trực tiếp `G6`. Tất cả tiêu chí nghiệm thu `G0–G7` được giữ nguyên không thay đổi.

## 5. Nguồn nhật ký và chiến lược dataset

### 5.1. Lựa chọn nguồn

Network Logs là phạm vi chính của đề tài. `conn.log` của Zeek mô tả các kết nối được quan sát, không cung cấp sẵn kết luận Attack/Normal cho log vận hành. Nhãn trong IoT-23 là nhãn được bổ sung cho nghiên cứu.

| Trường | Kiểu/ý nghĩa |
|---|---|
| ts, uid | Timestamp bắt đầu kết nối; định danh kết nối |
| id.orig_h, id.resp_h | IP bên khởi tạo, bên phản hồi |
| id.orig_p, id.resp_p | Port bên khởi tạo, bên phản hồi |
| proto, service | Giao thức và dịch vụ Zeek nhận diện |
| duration | Thời lượng kết nối (giây) |
| orig_bytes, resp_bytes | Byte payload theo hai hướng, có thể thiếu |
| orig_pkts, resp_pkts | Số gói theo hai hướng |
| conn_state, history | Trạng thái và lịch sử kết nối |
| missed_bytes | Số byte bị bỏ lỡ theo thông tin Zeek |
| label, detailed-label | Nhãn nghiên cứu bổ sung bởi dataset, không là feature inference |

Phải đọc schema thực tế của từng nguồn/phiên bản Zeek; bảng trên là các trường chính, không phải danh sách đầy đủ. Baseline hiện tại dùng 9 trường chuẩn hóa: `proto`, `service`, `src_port`, `dst_port`, `duration_s`, `orig_bytes`, `resp_bytes`, `orig_pkts`, `resp_pkts`.

### 5.2. Vai trò từng bộ dữ liệu

| Nguồn | Vai trò | Giới hạn |
|---|---|---|
| CTU IoT-23 | Dataset chính cho nghiên cứu Zeek, có `conn.log.labeled` và PCAP gốc | Mất cân bằng, thiên về IoT; khác môi trường VMware |
| UNSW-NB15 | Benchmark tham chiếu ML độc lập | Schema khác Zeek v1; không dùng trực tiếp artifact 42 feature để chấm 9 feature |
| Lab Zeek | Đánh giá domain shift và thực nghiệm triển khai | Hiện thiếu ground truth và các nhóm độc lập đủ số lượng |
| Synthetic fixture | Unit/integration test, replay có kiểm soát | Không phải bằng chứng chất lượng phát hiện thực tế |

Tính chuẩn hóa của nguồn dữ liệu không đồng nghĩa với việc dữ liệu đã được làm sạch. Hồ sơ khảo sát và tiền xử lý cần tối thiểu: nguồn và phiên bản, giấy phép, từ điển trường, mẫu dòng log đã chú thích, thống kê thiếu/trùng/nhãn sai/schema, quy trình làm sạch và báo cáo số dòng trước/sau. Nếu phát hiện lỗi hoặc không rõ nhãn thì ghi nhận, không tự suy diễn nhãn.

### 5.3. Quy tắc khoa học bắt buộc

- Đóng băng dữ liệu gốc, manifest, phiên bản parser và SHA-256. Chỉ đưa báo cáo tổng hợp không nhạy cảm lên Git.
- Chia TRAIN/VALIDATION/TEST theo nhóm host/capture/session độc lập trong khả năng dữ liệu; không chia ngẫu nhiên các dòng cùng phiên gây leakage. Kiểm tra trùng giữa tập; trùng sạch không tự chứng minh tính độc lập.
- Fit tiền xử lý, chọn feature, cân bằng lớp trên TRAIN; chọn ngưỡng và tham số trên VALIDATION. TEST chỉ đánh giá sau khi đóng băng phương án.
- Nếu dùng TEST để quyết định mô hình kế tiếp, phải ghi rõ đó là exploratory và tạo tập held-out mới cho đánh giá cuối.
- Không dùng UID, nhãn, ID kịch bản, đường dẫn file hay metadata tiết lộ lớp làm feature. Kiểm tra nguy cơ học thuộc host/port và lệch miền dữ liệu.
- Không tạo dữ liệu/nhãn giả rồi tuyên bố là ground truth thật. Dữ liệu chưa xác minh giữ trạng thái Unknown/Pending.
- Thực nghiệm lab cần hồ sơ phiên, người kiểm thử, thời gian đồng bộ, nguồn chứng cứ độc lập, quy tắc gắn nhãn và kiểm tra bất đồng. Không dùng chính dự đoán của AI để xác nhận nhãn.

## 6. Thiết kế nghiên cứu AI

### 6.1. Câu hỏi nghiên cứu đề xuất

- RQ1: AI dựa trên đặc trưng `conn.log` nhận diện lưu lượng có dấu hiệu tấn công hiệu quả đến mức nào trên dữ liệu chuẩn?
- RQ2: Tương quan log theo thời gian có cải thiện Precision/F1 và giảm cảnh báo sai so với mô hình từng flow không?
- RQ3: Mô hình học từ dữ liệu công khai suy giảm thế nào khi chuyển sang VMware lab, và phương án thích nghi có cải thiện kết quả trên tập lab độc lập không?
- RQ4: Hệ thống ingestion và inference tự động có độ trễ, độ ổn định và chất lượng cảnh báo ra sao?
- RQ5 (V11, đề xuất): corpus Zeek lớn hơn và đa dạng capture/nhãn cải thiện khả năng phân loại hành vi trên tập độc lập đến mức nào, xét đồng thời macro F1, recall từng lớp, FPR và khả năng từ chối dự đoán không chắc chắn?

Các câu hỏi nghiên cứu là cơ sở xây dựng giả thuyết, thiết kế thí nghiệm và đánh giá kết quả.

### 6.2. Phương pháp

Duy trì baseline Logistic Regression và baseline đơn giản không AI (ví dụ ngưỡng/rule do nhóm xác định để so sánh). Cân nhắc Random Forest hoặc mô hình phù hợp với dữ liệu có cấu trúc; không mặc định mô hình phức tạp hơn sẽ tốt hơn. So sánh đặc trưng từng flow với đặc trưng tổng hợp theo cửa sổ thời gian, kiểm tra ablation và độ nhạy ngưỡng. Chỉ dùng đặc trưng có thể tính được lúc suy luận, không dùng dữ liệu tương lai. Đánh giá mất cân bằng, hiệu chỉnh điểm dự đoán nếu cần, phân tích lỗi và domain shift. Ưu tiên mô hình suy luận cục bộ, có khả năng tái lập và không phụ thuộc vào dịch vụ AI thương mại.

### 6.3. Chỉ số báo cáo

| Chỉ số | Diễn giải |
|---|---|
| Precision = TP/(TP+FP) | Tỷ lệ cảnh báo đúng trong các dự đoán Attack |
| Recall = TP/(TP+FN) | Tỷ lệ Attack thật được phát hiện |
| F1 = 2PR/(P+R) | Cân bằng Precision và Recall |
| FPR = FP/(FP+TN) | Tỷ lệ cảnh báo nhầm trên Normal |
| PR-AUC / Average Precision | Chất lượng xếp hạng với lớp Attack hiếm (ghi rõ cách tính) |
| ROC-AUC | Chỉ số bổ sung, không thay thế Precision/PR-AUC |
| Detection latency | Thời gian từ sự kiện tham chiếu độc lập đến cảnh báo đã lưu |
| Ingestion/inference latency | Độ trễ xử lý riêng từng khâu; không đánh đồng detection latency |
| Throughput, loss, duplicate | Hiệu năng, thất thoát, trùng lặp log/alert |

Báo confusion matrix, support mỗi lớp, đơn vị phân tích (flow/window/event), tỷ lệ Attack, ngưỡng, khoảng bất định nếu phù hợp và số lần thực nghiệm. Khi mẫu độc hại ít hoặc cùng host, diễn giải thận trọng. Không lấy accuracy làm chỉ số duy nhất.

### 6.4. Mục tiêu định lượng tham khảo

Các ngưỡng định lượng sẽ được xác lập theo thiết kế thực nghiệm và điều kiện dữ liệu. Định hướng ban đầu: ưu tiên cải thiện rõ ràng Precision và F1 so với baseline IoT-23 hiện tại, không đánh đổi Recall một cách thiếu kiểm soát; đo FPR và độ trễ thực tế. Có thể đề xuất ngưỡng nghiệm thu sau khi xác định đủ dữ liệu và chi phí cảnh báo sai. Không được thay ngưỡng sau khi xem TEST rồi công bố như kết quả độc lập. Không dùng kết quả UNSW-NB15 để chứng minh chất lượng model Zeek.

## 7. Hạ tầng, kiểm thử và an toàn

Hạ tầng tham chiếu gồm Windows 11, Python 3.12, VMware, Ubuntu 24.04, Zeek 8.0.11, FastAPI và Next.js. Môi trường thử nghiệm sử dụng mạng Host-only cô lập. Các tham số triển khai cụ thể được quản lý trong hồ sơ cấu hình riêng; điều kiện môi trường được xác minh trước mỗi thực nghiệm.

Mọi thử nghiệm an ninh giới hạn trong môi trường do nhóm sở hữu và được phép. Kiểm tra cô lập mạng, không có route ra mục tiêu ngoài lab, giữ quyền tối thiểu, không vô hiệu hóa cơ chế bảo mật máy, không chạy malware hay tác vụ phá hoại. Người có thẩm quyền kiểm soát việc thực hiện thí nghiệm; phần mềm tự động hóa tập trung vào quan sát, phân tích, cảnh báo và đánh giá. Khi mất điều kiện an toàn, dừng phiên, bảo toàn chứng cứ và ghi blocker.

Kiểm thử bắt buộc gồm parser/schema, missing values, model artifact, scope guard, ingestion checkpoint/rotation/restart, dedup, model unavailable, alert persistence, API, frontend build, E2E trên browser, STOP và report integrity. Với live mode, kiểm tra Zeek ghi log theo vòng đời kết nối: không cam kết log xuất hiện ngay lúc packet đầu tiên nếu nguồn chưa ghi bản ghi. Tách độ trễ Zeek, vận chuyển, xử lý, inference và phát cảnh báo.

## 8. Roadmap theo cổng nghiệm thu

Kế hoạch được tổ chức theo các cổng nghiệm thu. Mỗi giai đoạn được đánh giá dựa trên đầu ra và minh chứng tương ứng; các công việc độc lập có thể được triển khai song song.

| Gate | Nội dung | Đầu ra tối thiểu |
|---|---|---|
| G0 | Nghiên cứu và khóa phạm vi | Master Plan, tài liệu SIEM/SOC, câu hỏi nghiên cứu |
| G1 | Dữ liệu và schema | Data dictionary, provenance, cleaning report, split manifest |
| G2 | Baseline và cải thiện AI | So sánh baseline, feature ablation, kết quả held-out và phân tích lỗi |
| G3 | Live ingestion | Log mới tự sinh, tiếp nhận tăng dần, rotation/restart/dedup được kiểm chứng |
| G4 | Live inference và alert | Model thật, input không có nhãn, cảnh báo tự động và trace UID/feature/model |
| G5 | SOC workflow | Alert list, search, triage thủ công, audit, export report và integrity |
| G6 | Đánh giá lab độc lập | Phiên bình thường và thực nghiệm được phép, ground truth độc lập, metrics và latency |
| G7 | Nghiệm thu hệ thống | Regression/CI/build, browser E2E, launcher, runbook, báo cáo và demo |

Thứ tự ưu tiên tiếp theo là hoàn thiện kiểm thử hồi quy, cải thiện chất lượng dữ liệu và mô hình, triển khai tiếp nhận nhật ký liên tục, tích hợp suy luận và cảnh báo tự động, đánh giá độc lập trong lab và nghiệm thu tổng thể. Phát triển giao diện phục vụ trực tiếp việc quan sát, điều tra và kiểm chứng hệ thống.

### Milestone mở rộng V11 (mục tiêu, chưa nghiệm thu)

| Milestone | Đầu ra cần kiểm chứng |
|---|---|
| V11-1 | Manifest corpus, số flow sạch và support từng lớp/từng split; kiểm tra leakage; mục tiêu TRAIN >100.000. |
| V11-2 | Benchmark so sánh frozen baseline với ứng viên mới, khóa protocol/threshold trước TEST; kết quả và phân tích lỗi. |
| V11-3 | Tích hợp model đa lớp experimental opt-in, cảnh báo và SOC có provenance; regression và parity. |
| V11-4 | Kiểm thử mô phỏng vô hại có kiểm soát và lưu lượng nền xen kẽ, ưu tiên fixture nếu chưa xác nhận scope; đánh giá offline riêng và ghi rõ giới hạn. |
| V11-5 | Đồng bộ tài liệu, demo, kết quả tổng hợp và checkpoint GitHub; chỉ cập nhật hồ sơ G6 khi đủ evidence độc lập. |

Hồ sơ cuối kỳ theo mẫu Dự án CNTT gồm báo cáo năm chương, bộ slide thuyết trình, poster và mã nguồn có hướng dẫn chạy. Bằng chứng nghiệm thu và các xác nhận hành chính được lưu theo mục đích sử dụng. [Danh mục bàn giao](DA005_FINAL_SUBMISSION.md)

### Mốc hoàn thiện trước khi nộp

| Thời điểm | Công việc và đầu ra |
|---|---|
| 29–30/11/2026 | Khóa baseline, sửa lỗi ảnh hưởng tới demo, đối chiếu kết quả offline và telemetry thật với nguồn chứng cứ. |
| Trước tối 01/12/2026 | Chuẩn bị bản sản phẩm, báo cáo cập nhật, ảnh minh chứng đã lọc, bản nháp slide và poster để GVHD góp ý. |
| 02–03/12/2026 | Tiếp nhận góp ý, diễn tập demo, rà lại bảng số liệu, quyền công bố và hồ sơ nộp. Ghi riêng phần G6 còn thiếu. |
| 04/12/2026 | Hạn nộp chính thức. Nhóm xác nhận bản cuối và thực hiện nộp theo quy định học phần. |

## 9. Tiêu chí nghiệm thu cuối cùng (Definition of Done)

Chỉ đánh dấu sản phẩm đạt mục tiêu khi tất cả tiêu chí bắt buộc có bằng chứng:

- [ ] Tài liệu lý thuyết SIEM/SOC và phạm vi Network Logs được nhóm hiểu và giải thích được.
- [ ] Ít nhất một dataset chuẩn có báo cáo làm sạch, schema, nhãn và manifest rõ ràng.
- [ ] Baseline và model lựa chọn được đánh giá trên dữ liệu held-out; báo cả lỗi và giới hạn.
- [ ] Có lưu lượng mạng phát sinh thực tế và log Zeek được sinh tự động trong lab.
- [ ] Live ingestion xử lý log mới không yêu cầu người dùng tải file; chịu được restart/rotation trong các ca đã kiểm thử.
- [ ] Model inference chạy trên log mới, đúng schema/version, không nhận ground truth.
- [ ] Cảnh báo tự động được ghi và hiển thị; liên kết chứng cứ, loại bỏ trùng, phân biệt score với verdict.
- [ ] Có đối chứng bình thường, thực nghiệm an ninh được phép và ground truth độc lập; có bằng chứng AI phát hiện thực tế hoặc báo rõ nếu không phát hiện.
- [ ] Đo Precision/Recall/F1/FPR và độ trễ end-to-end trên tập lab phù hợp; báo support và cách tính.
- [ ] Dashboard START/STOP, reload, alert, triage và report được kiểm thử; không hiển thị số 0 giả khi chưa score.
- [ ] Có launcher/runbook tái lập, full regression và CI có kết quả ghi rõ; skip có lý do.
- [ ] Có báo cáo học thuật, giới hạn, tài liệu tham khảo, minh chứng và phân công nhóm.

Mỗi tiêu chí nghiệm thu cần có minh chứng truy xuất được: phiên bản mã nguồn, phương pháp và điều kiện kiểm thử, kết quả, nguồn chứng cứ, thời điểm và người xác nhận. Các hạng mục chưa đủ bằng chứng được ghi nhận là chưa hoàn thành hoặc chưa xác minh.

## 10. Kịch bản trình bày trước hội đồng

1. Giới thiệu bài toán, SIEM/SOC, nguồn Network Logs và lý do chọn Zeek.
2. Trình bày dữ liệu chuẩn, quy trình làm sạch và kết quả so sánh AI, bao gồm giới hạn.
3. Mở dashboard, khởi động giám sát và xác nhận Zeek/backend/model sẵn sàng.
4. Quan sát lưu lượng bình thường. Người vận hành thực hiện phiên thực nghiệm an ninh được phép trong lab riêng, không truyền nhãn vào detector.
5. Quan sát log mới, kết quả inference, cảnh báo (nếu có), thời gian, chứng cứ và thao tác triage trên SOC.
6. Dừng phiên, xuất báo cáo và đối chiếu với hồ sơ ground truth độc lập; giải thích cả cảnh báo sai và bỏ sót.
7. Trình bày đóng góp, kết quả nghiên cứu và giới hạn. Nếu demo live lỗi, có thể dùng bằng chứng phiên thật đã lưu hoặc replay được ghi nhãn rõ ràng; không tuyên bố replay là live.

## 11. Kết quả bước đầu tại ngày 29/11/2026

**Nhánh tích hợp:** `codex/da005-integrated-20261129`  
**SHA được kiểm tra:** `caf1e41b2e2f7149836e9d38e1243610c322f66f`  
**Nguồn:** GitHub `docs/CODEX_HANDOFF.md` và hai báo cáo trong `reports/` tại nhánh trên. Các kết quả dưới đây được tổng hợp từ hồ sơ kiểm thử và báo cáo tại phiên bản mã nguồn nêu trên; chưa phải kết quả tái kiểm chứng độc lập.

- Giai đoạn tích hợp ban đầu: 2.259 Python test passed, 16 skipped; Next.js typecheck/lint/build pass; Chrome E2E START/STOP/reload/report với lưu lượng lành tính được ghi nhận. Đây là kết quả trước V3, không áp dụng mặc nhiên cho code mới.
- Giai đoạn huấn luyện và tích hợp mô hình: đã chuẩn bị IoT-23, export Logistic Regression JSON-only và tích hợp model nghiên cứu vào đường VMware; test nhóm 92 passed và 47 passed; frontend build được ghi nhận pass. Kiểm thử hồi quy toàn bộ sau tích hợp, CI và kiểm thử end-to-end trên VMware với mô hình mới chưa được xác nhận.
- Pipeline hiện vẫn có snapshot chờ Zeek flush 125 giây. Chưa chứng minh continuous detection, chưa đo detection latency thật.
- Kiểm thử liên kết hai phân hệ sử dụng dữ liệu kiểm thử offline; chưa xác nhận khả năng phát hiện từ thực nghiệm an ninh trực tiếp.
- Dữ liệu lab riêng: 83 flow duy nhất được audit; 16 flow có nhãn chưa adjudicate độc lập (4 Normal, 12 Attack), 20 flow trong template nhãn null. Chưa đủ căn cứ đánh giá lab độc lập.

### Benchmark hiện có (offline, không phải chất lượng live)

| Chỉ số TEST | IoT-23, 9 feature | IoT-23, 7 feature (bỏ port) | UNSW-NB15 tham chiếu |
|---|---:|---:|---:|
| Attack Precision | 3,97% | 5,07% | 84,11% |
| Attack Recall | 78,57% | 78,57% | 98,09% |
| Attack F1 | 7,56% | 9,52% | 90,57% |
| FPR | 5,73% | 4,43% | Không dùng để đối chiếu trực tiếp |
| TP / FP / FN | 11 / 266 / 3 | 11 / 206 / 3 | Khác corpus/schema |

IoT-23 subset: 12.984 flow trên 6 capture; TRAIN 4.663 (32 Attack), VALIDATION 3.661 (16 Attack), TEST 4.660 (14 Attack). Model 9 feature đánh dấu cả 3 flow lành tính trong một snapshot VMware là ứng viên cần xem xét. Đây là dấu hiệu domain shift đáng nghiên cứu, không phải ước lượng FPR tổng thể của lab. Không suy luận rằng dataset nào tốt hơn chỉ từ so sánh chỉ số giữa các corpus.

Kết quả bước đầu cho thấy các thành phần phần mềm nền tảng đã được tích hợp. Chất lượng mô hình trên tập Zeek, khả năng phát hiện trực tiếp và đánh giá thực nghiệm độc lập vẫn là các vấn đề cần giải quyết.

## 12. Quản lý cấu hình và bảo đảm chất lượng

Mã nguồn, tài liệu và báo cáo tổng hợp được quản lý phiên bản nhằm bảo đảm khả năng truy xuất và tái lập. Mỗi thay đổi cần xác định phạm vi, kiểm thử tương ứng và ghi nhận kết quả. Các dữ liệu nhạy cảm, thông tin xác thực và chứng cứ thô được quản lý riêng, không công bố trong repository.

Các bản tích hợp cần được rà soát trước khi hợp nhất. Hồ sơ tiến độ duy trì liên kết giữa phiên bản mã nguồn, hạng mục nghiên cứu, kết quả kiểm thử, giới hạn và công việc tiếp theo. Trạng thái nghiệm thu được xác định trên cơ sở minh chứng thay vì số lượng tính năng hoặc thay đổi mã nguồn.

Nhánh tích hợp trên GitHub là nguồn checkpoint chính thức của nhóm. Mỗi milestone đã kiểm chứng được ghi trong handoff, rà soát diff và dữ liệu được phép công bố, rồi commit và push đúng nhánh tích hợp trong phạm vi đã được giao. Đối chiếu SHA local/remote và trạng thái CI giúp truy xuất phiên bản dùng để viết báo cáo.

## 13. Tài liệu nghiên cứu và nguồn bằng chứng

Tài liệu tham khảo:

1. NIST, *Guide to Computer Security Log Management*, SP 800-92, 2006 (bản final): https://csrc.nist.gov/pubs/sp/800/92/final — nền tảng quản lý nhật ký; DOI https://doi.org/10.6028/NIST.SP.800-92.
2. MITRE, *11 Strategies of a World-Class Cybersecurity Operations Center*, 2022: https://www.mitre.org/news-insights/publication/11-strategies-world-class-cybersecurity-operations-center — chức năng, con người, quy trình và vận hành SOC.
3. Zeek, *Connection Log (`conn.log`)*: https://docs.zeek.org/en/current/reference/logs/conn.html — tham khảo schema và ý nghĩa bản ghi; khi triển khai đối chiếu phiên bản Zeek cài trên lab.
4. Stratosphere Laboratory, *IoT-23: A labeled dataset with malicious and benign IoT network traffic*: https://www.stratosphereips.org/datasets-iot23 ; bản lưu trữ https://zenodo.org/records/4743746 — nguồn Zeek có nhãn, mô tả capture và quá trình gắn nhãn.
5. UNSW Research, *The UNSW-NB15 Dataset*: https://research.unsw.edu.au/projects/unsw-nb15-dataset — dataset tham chiếu và điều kiện sử dụng nghiên cứu.

Nguồn bằng chứng dự án (nhánh tích hợp):

- [Hồ sơ kết quả thực nghiệm và hình giao diện V9](DA005_RESEARCH_REPORT_V8.md) và [ma trận nghiệm thu hiện hành](DA005_ACCEPTANCE_MATRIX.md).

- Handoff: https://github.com/tbao4151/DA_CNTT/blob/caf1e41b2e2f7149836e9d38e1243610c322f66f/docs/CODEX_HANDOFF.md
- Benchmark IoT-23: https://github.com/tbao4151/DA_CNTT/blob/caf1e41b2e2f7149836e9d38e1243610c322f66f/reports/zeek_iot23_offline_benchmark_20261129.json
- Red/Blue offline handoff: https://github.com/tbao4151/DA_CNTT/blob/caf1e41b2e2f7149836e9d38e1243610c322f66f/reports/red_blue_offline_handoff_verification_20261129.json

Khảo sát tài liệu tiếp theo tập trung vào hệ thống phát hiện xâm nhập dựa trên học máy (ML-IDS), mất cân bằng lớp, dịch chuyển phân phối dữ liệu và phương pháp đánh giá hệ thống.

## 14. Quản lý phiên bản Master Plan

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| 1.0 | 29/11/2026 | Xác lập phạm vi Mini-SIEM, AI, SOC, nhật ký mạng, phát hiện trực tiếp và tiêu chí nghiệm thu. |
| 1.1 | 29/11/2026 | Chuẩn hóa văn phong học thuật, tách quy trình triển khai nội bộ khỏi kế hoạch nghiên cứu; giữ nguyên mục tiêu và tiêu chí đánh giá. |
| 1.2 | 29/11/2026 | Theo yêu cầu triển khai V9 của nhóm, làm rõ vai trò Red/Blue/SOC, bốn chế độ vận hành, bằng chứng live, checkpoint và mốc gửi bản góp ý trước hạn nộp. Giữ tiêu chí G0–G7. Phạm vi thực nghiệm, mục tiêu định lượng và nghiệm thu cuối còn cần nhóm/GVHD xác nhận. |
| 1.3 | 30/11/2026 | Nhóm đề xuất V11: corpus Zeek hơn 100.000 flow TRAIN, multiclass detection, điều phối mô phỏng vô hại và lưu lượng nền, cảnh báo có loại dự đoán. Giữ V10 làm baseline, không thay đổi tiêu chí nghiệm thu hiện hành. Phạm vi mới và mục tiêu định lượng còn cần GVHD xác nhận. |
| 1.4 | 30/11/2026 | Hoàn thiện sản phẩm web thống nhất V12 tích hợp đánh giá hỗn hợp AI đa lớp trên `/automated-lab` cạnh Synthetic Replay V10 và `/vmware-session`; cập nhật hồ sơ Word/PDF, dàn ý slide/poster và gói bàn giao GVHD V12. Giữ nguyên tiêu chí nghiệm thu G0–G7 và bản mặc định V10. |

Mỗi lần đổi phạm vi, câu hỏi nghiên cứu hoặc tiêu chí nghiệm thu, ghi quyết định, lý do, người xác nhận và tác động. Trạng thái triển khai được cập nhật trong hồ sơ tiến độ; mục tiêu nghiên cứu chỉ thay đổi khi có quyết định được ghi nhận.

**Kết luận:** DA005 hướng đến một nguyên mẫu Mini-SIEM có khả năng tự động thu thập nhật ký mạng thực tế, phân tích độc lập bằng AI, phát cảnh báo có chứng cứ và hỗ trợ điều tra. Hiệu quả của hệ thống được đánh giá thông qua dữ liệu chuẩn và thực nghiệm an ninh được cấp phép, với phương pháp và giới hạn được trình bày minh bạch.
