# DA005 — MASTER PLAN & PROJECT CHARTER

**Đề tài:** Ứng dụng AI trong phân tích nhật ký hệ thống và phát hiện tấn công  
**Tên sản phẩm đề xuất:** SENTINEL LAB — AI-Powered Mini-SIEM & SOC Cybersecurity Platform  
**Phiên bản:** 1.0 | **Ngày chốt định hướng:** 29/11/2026  
**Học phần:** Dự án CNTT — Trường Đại học Tôn Đức Thắng  
**GVHD:** Trương Đình Tú | **Nhóm:** 2 sinh viên  
**Repository:** https://github.com/tbao4151/DA_CNTT  
**Tính chất:** Tài liệu định hướng nội bộ; chưa phải đề cương được GVHD phê duyệt.

---

## 0. Cách sử dụng tài liệu

Đây là tài liệu gốc (Single Source of Truth) về mục tiêu, phạm vi, kiến trúc đích và tiêu chí hoàn thành của DA005. Khi tiếp tục phát triển bằng Codex, Antigravity, Gemini hoặc công cụ khác, đọc tài liệu này trước, sau đó đọc `docs/CODEX_HANDOFF.md` và kiểm tra trạng thái Git thực tế.

- Master Plan quy định **phải xây dựng cái gì và vì sao**; handoff ghi lại **đã làm gì, bằng chứng nào có, tiếp theo làm gì**.
- Các prompt theo phiên chỉ là kế hoạch thực thi, không thay thế mục tiêu tổng thể.
- Khi phát hiện mâu thuẫn, ưu tiên tên đề tài và yêu cầu GVHD đã được xác nhận, sau đó cập nhật Master Plan có ghi lịch sử thay đổi; không tự ý đổi mục tiêu để phù hợp với chức năng đang có.
- Không đưa mật khẩu, khóa SSH, token, private profile hoặc dữ liệu thực nghiệm nhạy cảm vào tài liệu này.
- Các kết quả tại mục 11 là ảnh chụp tiến độ ngày 29/11/2026, không mặc nhiên là trạng thái hiện hành ở những phiên sau.

## 1. Căn cứ và lý do chọn hướng nghiên cứu

### 1.1. Yêu cầu của giảng viên

Yêu cầu Tuần 1 được nhóm cung cấp: xác định rõ loại nhật ký cần phân tích (Windows Event Logs, Linux Syslog, Web Server Logs hoặc Network Logs); tiếp cận các dataset chuẩn thế giới; chọn ít nhất một bộ dữ liệu sạch và hiểu cấu trúc từng dòng log.

Định hướng bổ sung từ GVHD: “Các em đọc nghiên cứu SIEM, SOC và rồi suy nghĩ tự đưa ra ý tưởng xem mình cần làm gì? Phải chủ động đọc tài liệu và tự nghiên cứu chứ không phải chờ Thầy cầm tay chỉ việc”.

Các phát biểu trên là căn cứ định hướng do nhóm cung cấp, không phải xác nhận rằng GVHD đã phê duyệt kiến trúc, thuật toán hay chỉ tiêu trong tài liệu này.

### 1.2. Bài toán nghiên cứu

Nhật ký an ninh mạng thường có khối lượng lớn, phân bố lớp mất cân bằng và hành vi thay đổi theo môi trường. Phân tích thủ công tốn thời gian; các quy tắc đơn giản có thể bỏ sót hoặc cảnh báo nhầm. Cần đánh giá liệu mô hình học máy có thể khai thác đặc trưng nhật ký mạng và ngữ cảnh thời gian để hỗ trợ nhận diện hành vi tấn công, đồng thời cung cấp chứng cứ hữu ích cho người vận hành.

### 1.3. Định vị sản phẩm

DA005 là nguyên mẫu **Mini-SIEM ứng dụng AI, tập trung vào Network Connection Logs, tích hợp giao diện mô phỏng quy trình SOC**. Không tuyên bố xây dựng SIEM đa nguồn cấp doanh nghiệp hoặc SOC hoàn chỉnh.

SIEM cung cấp năng lực quản lý, tìm kiếm, tương quan và phân tích sự kiện. SOC là chức năng vận hành gồm con người, quy trình và công nghệ; dashboard chỉ là công cụ hỗ trợ SOC. Zeek là cảm biến/công cụ phân tích mạng, không phải dataset hay bản thân mô hình AI.

## 2. Mục tiêu cố định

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

### 2.3. Nguyên tắc không được đánh đổi

- Mục tiêu cuối là phát hiện từ **lưu lượng mạng phát sinh thực tế**, không chỉ nạp file log có sẵn. Log là đầu vào hợp lệ và bắt buộc của đề tài; điều quan trọng là nguồn gốc, tính tự động và sự độc lập của phép thử.
- AI phải thực sự suy luận trên đặc trưng đầu vào. Không gán nhãn trước cho Blue Team, không dùng kết quả từ bộ điều phối thực nghiệm để làm tín hiệu dự đoán.
- Một lần bấm START có thể khởi động giám sát và thu thập; việc thực hiện thí nghiệm an ninh do người có thẩm quyền kiểm soát riêng. Không thiết kế AI tự động khai thác mục tiêu hoặc tự mở rộng phạm vi kiểm thử.
- Cảnh báo tự động là nghi vấn do hệ thống phát hiện, không đồng nghĩa sự cố đã được chuyên viên xác nhận.
- Không báo hoàn thành chỉ vì giao diện đẹp, code có nhiều test hoặc baseline có Recall cao.

## 3. Phạm vi và thứ tự ưu tiên

| Mức | Phạm vi |
|---|---|
| P0 — Bắt buộc | Zeek conn.log, chất lượng dữ liệu, AI detection, tiếp nhận log mới, cảnh báo, chứng cứ, đánh giá độc lập, demo thực tế |
| P1 — Quan trọng | Tương quan theo thời gian, phân tích lỗi, SOC triage, tìm kiếm, quản lý phiên, báo cáo, độ trễ |
| P2 — Mở rộng | Nguồn Zeek bổ sung (DNS/HTTP/SSH nếu phù hợp), giải thích mô hình, giao diện nâng cao, nghiên cứu policy lựa chọn fixture offline |
| Ngoài phạm vi | SIEM cấp doanh nghiệp, bảo đảm phát hiện mọi loại tấn công, SOC đầy đủ nhân sự/quy trình 24/7, khai thác tự động, malware thực thi, tấn công ngoài lab, phản ứng tự động gây gián đoạn |

Tỷ trọng định hướng nguồn lực (đề xuất, không phải tiến độ): 60% Blue Team AI/Mini-SIEM, 25% SOC và vận hành, 15% hạ tầng/thực nghiệm. Điều chỉnh nếu GVHD yêu cầu, nhưng luôn giữ phát hiện tấn công là trọng tâm.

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
| Red Team nghiên cứu | Tổ chức fixture offline và hồ sơ thực nghiệm; không điều khiển tấn công tự động |
| Evaluator | Đối chiếu dự đoán với ground truth độc lập, tính chỉ số và giới hạn |

### Ba chế độ sản phẩm phải phân biệt rõ

| Chế độ | Nguồn | Vai trò |
|---|---|---|
| Dataset / Offline | Dữ liệu chuẩn có nhãn | Huấn luyện và benchmark có thể tái lập |
| Live Monitoring | Nhật ký Zeek mới từ hoạt động mạng thực tế | Chứng minh ingestion và inference hoạt động tự động |
| Cyber Lab Evaluation | Phiên thực nghiệm được cấp phép, ground truth độc lập | Đánh giá khả năng phát hiện và cảnh báo trong môi trường lab |

Synthetic replay hoặc PCAP fixture vẫn hữu ích cho regression, nhưng phải ghi nhãn riêng; không được thay thế bằng chứng live. Snapshot là chế độ fallback/batch, không được gọi là streaming nếu vẫn chờ toàn bộ phiên mới xử lý.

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

Có dataset chuẩn không đồng nghĩa đã có dataset sạch. Hồ sơ Tuần 1 cần tối thiểu: nguồn và phiên bản, giấy phép, từ điển trường, mẫu dòng log đã chú thích, thống kê thiếu/trùng/nhãn sai/schema, quy trình làm sạch và báo cáo số dòng trước/sau. Nếu phát hiện lỗi hoặc không rõ nhãn thì ghi nhận, không tự suy diễn nhãn.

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

Đây là câu hỏi đề xuất để nhóm thảo luận với GVHD, chưa phải giả thuyết đã được xác nhận.

### 6.2. Phương pháp

Duy trì baseline Logistic Regression và baseline đơn giản không AI (ví dụ ngưỡng/rule do nhóm xác định để so sánh). Cân nhắc Random Forest hoặc mô hình phù hợp với dữ liệu có cấu trúc; không mặc định mô hình phức tạp hơn sẽ tốt hơn. So sánh đặc trưng từng flow với đặc trưng tổng hợp theo cửa sổ thời gian, kiểm tra ablation và độ nhạy ngưỡng. Chỉ dùng đặc trưng có thể tính được lúc suy luận, không dùng dữ liệu tương lai. Đánh giá mất cân bằng, hiệu chỉnh điểm dự đoán nếu cần, phân tích lỗi và domain shift. Không sử dụng API AI trả phí làm điều kiện hoạt động của detector.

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

Chưa có ngưỡng chất lượng bắt buộc do GVHD chốt. Đề xuất để thảo luận: ưu tiên cải thiện rõ ràng Precision và F1 so với baseline IoT-23 hiện tại, không đánh đổi Recall một cách thiếu kiểm soát; đo FPR và độ trễ thực tế. Có thể đề xuất ngưỡng nghiệm thu sau khi xác định đủ dữ liệu và chi phí cảnh báo sai. Không được thay ngưỡng sau khi xem TEST rồi công bố như kết quả độc lập. Không dùng kết quả UNSW-NB15 để chứng minh chất lượng model Zeek.

## 7. Hạ tầng, kiểm thử và an toàn

Hạ tầng hiện biết: Windows 11, Python 3.12, VMware, Ubuntu 24.04, Zeek 8.0.11, FastAPI và Next.js. Repo làm việc `E:\DA_CNTT`, dữ liệu riêng `E:\DA005_Private`. Lab VMnet2 Host-only, host `192.168.77.1`, guest `192.168.77.20`, interface `ens33`, nguồn log `/opt/zeek/logs/current/conn.log`. Đây là cấu hình tham chiếu; phải kiểm tra lại ở mỗi máy/phiên. Không đưa thông tin xác thực vào Git.

Mọi thử nghiệm an ninh giới hạn trong môi trường do nhóm sở hữu và được phép. Kiểm tra cô lập mạng, không có route ra mục tiêu ngoài lab, giữ quyền tối thiểu, không vô hiệu hóa cơ chế bảo mật máy, không chạy malware hay tác vụ phá hoại. Người có thẩm quyền kiểm soát việc thực hiện thí nghiệm; phần mềm tự động hóa tập trung vào quan sát, phân tích, cảnh báo và đánh giá. Khi mất điều kiện an toàn, dừng phiên, bảo toàn chứng cứ và ghi blocker.

Kiểm thử bắt buộc gồm parser/schema, missing values, model artifact, scope guard, ingestion checkpoint/rotation/restart, dedup, model unavailable, alert persistence, API, frontend build, E2E trên browser, STOP và report integrity. Với live mode, kiểm tra Zeek ghi log theo vòng đời kết nối: không cam kết log xuất hiện ngay lúc packet đầu tiên nếu nguồn chưa ghi bản ghi. Tách độ trễ Zeek, vận chuyển, xử lý, inference và phát cảnh báo.

## 8. Roadmap theo cổng nghiệm thu

Không gắn thời hạn giả định. Mỗi giai đoạn chỉ hoàn thành khi có bằng chứng; có thể làm song song các việc không phụ thuộc nhau.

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

Ưu tiên từ checkpoint hiện tại: kiểm tra full regression V3 chưa xác nhận; củng cố data pipeline và chất lượng model; xây ingestion liên tục; tích hợp inference/alert trên log mới; kiểm chứng trong lab độc lập; hoàn thiện SOC và nghiệm thu. Không tiếp tục mở rộng UI nếu G2–G4 chưa đạt, trừ việc cần để quan sát và kiểm chứng.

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

Không dùng checkbox đã hoàn thành trong tài liệu này để thay bằng chứng. Mỗi gate cần commit SHA, lệnh/điều kiện kiểm thử, kết quả, đường dẫn chứng cứ phù hợp, thời gian, người/agent xác nhận và blocker. Nếu thiếu thì dùng `PARTIAL`, `NOT_RUN`, `BLOCKED` hoặc `UNVERIFIED`, không dùng `PASS`.

## 10. Kịch bản trình bày trước hội đồng

1. Giới thiệu bài toán, SIEM/SOC, nguồn Network Logs và lý do chọn Zeek.
2. Trình bày dữ liệu chuẩn, quy trình làm sạch và kết quả so sánh AI, bao gồm giới hạn.
3. Mở dashboard, khởi động giám sát và xác nhận Zeek/backend/model sẵn sàng.
4. Quan sát lưu lượng bình thường. Người vận hành thực hiện phiên thực nghiệm an ninh được phép trong lab riêng, không truyền nhãn vào detector.
5. Quan sát log mới, kết quả inference, cảnh báo (nếu có), thời gian, chứng cứ và thao tác triage trên SOC.
6. Dừng phiên, xuất báo cáo và đối chiếu với hồ sơ ground truth độc lập; giải thích cả cảnh báo sai và bỏ sót.
7. Trình bày đóng góp, kết quả nghiên cứu và giới hạn. Nếu demo live lỗi, có thể dùng bằng chứng phiên thật đã lưu hoặc replay được ghi nhãn rõ ràng; không tuyên bố replay là live.

## 11. Checkpoint tiến độ ghi nhận ngày 29/11/2026

**Nhánh tích hợp:** `codex/da005-integrated-20261129`  
**SHA được kiểm tra:** `caf1e41b2e2f7149836e9d38e1243610c322f66f`  
**Nguồn:** GitHub `docs/CODEX_HANDOFF.md` và hai báo cáo trong `reports/` tại nhánh trên. Trạng thái là bằng chứng được ghi trong repository/nhật ký agent, không phải một lần kiểm thử độc lập mới trên laptop.

- V2: 2.259 Python test passed, 16 skipped; Next.js typecheck/lint/build pass; Chrome E2E START/STOP/reload/report với lưu lượng lành tính được ghi nhận. Đây là kết quả trước V3, không áp dụng mặc nhiên cho code mới.
- V3: đã chuẩn bị IoT-23, export Logistic Regression JSON-only và tích hợp model nghiên cứu vào đường VMware; test nhóm 92 passed và 47 passed; frontend build được ghi nhận pass. Full regression sau V3, GitHub Actions và VMware E2E với model mới chưa được xác nhận.
- Pipeline hiện vẫn có snapshot chờ Zeek flush 125 giây. Chưa chứng minh continuous detection, chưa đo detection latency thật.
- Handoff Red/Blue V3 dùng fixture offline; `execution_enabled=false`, không phải phiên tấn công thật.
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

Tóm tắt: **đúng hướng đề tài, phần mềm nền tảng đã tiến triển, nhưng AI live detection và nghiệm thu thực nghiệm chưa hoàn thành.** Không sử dụng tỷ lệ phần trăm tiến độ tùy ý thay cho các gate có bằng chứng.

## 12. Quy trình làm việc với agent và quản lý Git

1. Đọc Master Plan, handoff, trạng thái Git và commit remote; xác minh các thay đổi local trước khi tiếp quản.
2. Chọn nhiệm vụ theo gate chưa đạt, xác định điều kiện hoàn thành trước khi sửa code.
3. Sử dụng nhánh tích hợp hiện có hoặc nhánh được nhóm phê duyệt; chỉ một agent sửa cùng worktree tại một thời điểm. Không overwrite code đang làm dở.
4. Kiểm thử phạm vi thay đổi, kiểm tra diff và bí mật trước commit. Commit nhỏ có nội dung rõ, push checkpoint thường xuyên; không force push, không tự merge main, không xóa nhánh/dữ liệu.
5. Cập nhật `docs/CODEX_HANDOFF.md` sau mỗi increment: base SHA, thay đổi, test, bằng chứng, trạng thái gate, blocker và việc tiếp theo. Không đưa thông tin xác thực vào prompt chung hay log commit.
6. Khi bị giới hạn quota hoặc lỗi môi trường, bảo toàn checkpoint đã kiểm tra; nhiệm vụ chưa xong ghi rõ. Không hạ tiêu chuẩn test để tạo PASS.
7. Chỉ merge khi nhóm duyệt, CI và tiêu chí nghiệm thu phù hợp đã được xác nhận. Không phát sinh chi phí nếu chưa được người dùng đồng ý.

### Đoạn lệnh dùng khi chuyển phiên (không chứa bí mật)

> Đọc `docs/DA005_MASTER_PLAN.md` và `docs/CODEX_HANDOFF.md`, kiểm tra Git local/remote, tiếp tục gate chưa đạt có ưu tiên cao nhất. Bảo toàn tiến độ và chạy kiểm thử tương ứng; commit/push checkpoint nhỏ sau khi kiểm tra diff và cập nhật handoff. Không thay đổi mục tiêu nghiên cứu, không đánh đồng synthetic/offline với live, không khai báo kết quả thiếu chứng cứ. Giữ nguyên ranh giới thực nghiệm an toàn và không phát sinh chi phí.

## 13. Tài liệu nghiên cứu và nguồn bằng chứng

Nguồn chính thống đã tra cứu ngày 29/11/2026:

1. NIST, *Guide to Computer Security Log Management*, SP 800-92, 2006 (bản final): https://csrc.nist.gov/pubs/sp/800/92/final — nền tảng quản lý nhật ký; DOI https://doi.org/10.6028/NIST.SP.800-92.
2. MITRE, *11 Strategies of a World-Class Cybersecurity Operations Center*, 2022: https://www.mitre.org/news-insights/publication/11-strategies-world-class-cybersecurity-operations-center — chức năng, con người, quy trình và vận hành SOC.
3. Zeek, *Connection Log (`conn.log`)*: https://docs.zeek.org/en/current/reference/logs/conn.html — tham khảo schema và ý nghĩa bản ghi; khi triển khai đối chiếu phiên bản Zeek cài trên lab.
4. Stratosphere Laboratory, *IoT-23: A labeled dataset with malicious and benign IoT network traffic*: https://www.stratosphereips.org/datasets-iot23 ; bản lưu trữ https://zenodo.org/records/4743746 — nguồn Zeek có nhãn, mô tả capture và quá trình gắn nhãn.
5. UNSW Research, *The UNSW-NB15 Dataset*: https://research.unsw.edu.au/projects/unsw-nb15-dataset — dataset tham chiếu và điều kiện sử dụng nghiên cứu.

Nguồn bằng chứng dự án (nhánh tích hợp):

- Handoff: https://github.com/tbao4151/DA_CNTT/blob/caf1e41b2e2f7149836e9d38e1243610c322f66f/docs/CODEX_HANDOFF.md
- Benchmark IoT-23: https://github.com/tbao4151/DA_CNTT/blob/caf1e41b2e2f7149836e9d38e1243610c322f66f/reports/zeek_iot23_offline_benchmark_20261129.json
- Red/Blue offline handoff: https://github.com/tbao4151/DA_CNTT/blob/caf1e41b2e2f7149836e9d38e1243610c322f66f/reports/red_blue_offline_handoff_verification_20261129.json

Các nguồn trên là điểm xuất phát để nhóm tự đọc, ghi chú và tổng hợp trích dẫn trong báo cáo; không thay thế việc đọc tài liệu hoặc khảo sát nghiên cứu liên quan về ML-IDS, class imbalance, concept/domain shift và đánh giá hệ thống.

## 14. Quản lý phiên bản Master Plan

| Phiên bản | Ngày | Thay đổi |
|---|---|---|
| 1.0 | 29/11/2026 | Chốt định hướng Mini-SIEM/AI/SOC, Network Logs, live detection, tiêu chí nghiệm thu và checkpoint V3; chờ nhóm/GVHD xác nhận các mục tiêu đề xuất |

Mỗi lần đổi phạm vi, câu hỏi nghiên cứu hoặc tiêu chí nghiệm thu, ghi quyết định, lý do, người xác nhận và tác động. Trạng thái công việc cập nhật ở handoff thay vì sửa lại mục tiêu để khớp tiến độ.

**Tiêu chuẩn xuyên suốt:** Nhật ký thực tế được thu thập tự động; AI phân tích độc lập; cảnh báo có chứng cứ; thực nghiệm an ninh được phép; hiệu quả được đánh giá trung thực. Đó là sản phẩm mà DA005 cần hướng tới.
