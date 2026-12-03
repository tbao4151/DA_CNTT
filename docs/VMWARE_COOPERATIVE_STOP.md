# DA005 VMware — Cooperative STOP cho phiên thử nghiệm Host-only

Chức năng dừng này áp dụng cho CLI operator-assisted stepwise ở Python, không phải nút STOP trong giao diện web synthetic replay. Chỉ dùng với VMware Host-only thuộc quyền quản lý của nhóm sau khi xác minh cấu hình mạng, máy ảo, quyền và Zeek interface. Các kịch bản vẫn là kết nối lành tính, không phải exploit hoặc AI tự tạo tấn công.

## Kích hoạt STOP

Trước một phiên thực sự, Windows PowerShell phải có thư mục bằng chứng riêng tư nằm NGOÀI Git:

    New-Item -ItemType Directory -Force "$HOME/DA005-private\captures" | Out-Null

Dùng đường dẫn cố định của marker, chưa tạo trước lúc bắt đầu:

    $HOME/DA005-private\captures\DA005_STOP.flag

Trước khi cấp quyền thực thi, kiểm tra marker không tồn tại. Nếu tồn tại, phiên mới bị từ chối trước khi thực hiện thao tác mạng. Không tự xóa marker khi một phiên còn đang chạy.

Ví dụ dry-run (không phát gói tin và không SCP):

    py -3.12 scripts/run_vmware_progress_file.py --jsonl-file "$HOME/DA005-private\captures\phase-001.jsonl" --source-ip 192.168.77.1 --target-ip 192.168.77.20 --cidr 192.168.77.0/24 --scenario connection_shift --user YOUR_UBUNTU_USER --known-hosts "$HOME\.ssh\known_hosts" --output-dir "$HOME/DA005-private\captures" --stop-file "$HOME/DA005-private\captures\DA005_STOP.flag"

Địa chỉ IP là ví dụ lịch sử, cần xác minh thực tế. Nếu và chỉ nếu các xác minh độc lập về mạng Host-only, scope, SSH và bằng chứng hoàn tất, người vận hành có thể chạy cùng lệnh với --execute --operator-confirmed-hostonly.

Để đề nghị DỪNG trong lúc CLI đang chạy, mở PowerShell khác và tạo marker:

    New-Item -ItemType File -Path "$HOME/DA005-private\captures\DA005_STOP.flag" -Force

Hệ thống kiểm tra marker trước gói tin đầu tiên, trước từng lượt kết nối tiếp theo (tối đa bốn), sau Red, sau thời gian chờ Zeek flush và trước SCP, sau Zeek/Blue bridge, trước audit và trước khi phát kết quả hoàn tất.

Nếu thấy STOP, chương trình thoát với mã lỗi. Terminal JSONL là trạng thái refused, với cờ xác minh AI/SOC/tấn công vẫn false. Sự kiện trước đó (nếu có) được giữ lại, nhưng không có terminal completed. Giao diện hiển thị trạng thái từ chối hoặc lỗi.

Nếu marker được phát hiện **sau ít nhất một lượt kết nối đã trả về**, Red Team tạo thêm một biên nhận RIÊNG TƯ với tên da005_benign_*.json và các trường mode = BENIGN_LAB_ABORTED, probe_sequence_completed = false, completion_status = operator_stopped_before_next_probe. Biên nhận lưu số lượt đã thử, từng sự kiện được trả về và số lượt dự kiến; đây không phải bằng chứng Zeek đã ghi được lưu lượng hoặc mô hình đã phát hiện tấn công. Terminal JSONL vẫn là refused, không in địa chỉ mạng hay đường dẫn riêng tư. Nếu STOP có sẵn trước lượt đầu, không có biên nhận lưu lượng vì chưa thử kết nối.

Nếu hệ điều hành chấm dứt tiến trình hoặc người vận hành ngắt trong một thao tác socket đang chặn trước khi trả về, có thể không có biên nhận đầy đủ. Trường hợp này phải ghi rõ là thiếu bằng chứng; không suy đoán số gói tin chỉ từ JSONL. Không đưa tệp biên nhận chứa địa chỉ mạng lên GitHub.

GIỚI HẠN: Đây là dừng HỢP TÁC tại ranh giới các bước, KHÔNG phải kill switch thời gian thực. Không bảo đảm ngắt socket hoặc SCP đang thực hiện. Trong trường hợp khẩn cấp, dừng phiên bằng terminal hoặc cô lập VM theo đúng quy trình.

Có thể nhấn Ctrl+C trên terminal CLI; chương trình cố gắng phát refused khi nhận KeyboardInterrupt. Nếu Ctrl+C xảy ra TRONG KHOẢNG CHỜ giữa hai lượt kết nối đã có ít nhất một sự kiện trả về, hệ thống còn lưu biên nhận BENIGN_LAB_ABORTED với completion_status = keyboard_interrupt_between_probes. Nếu Ctrl+C xảy ra ngay trong một socket chưa trả về, bộ đếm có thể không phản ánh chính xác lưu lượng đã gửi. Nếu process bị kill tức thời, dòng terminal có thể không xuất hiện; JSONL lúc đó là DỞ DANG. Không bao giờ sửa bằng chứng để tạo kết quả completed giả.

Chỉ sau khi chắc chắn không còn phiên chạy, nhóm mới có thể lưu marker cùng dấu thời gian vào hồ sơ riêng rồi xóa marker có chủ đích trước phiên kế tiếp.

Chức năng này không biến dự án thành One-Click dual-AI, không xác minh nguồn gốc capture, không tạo SOC case live, và không chứng minh khả năng phát hiện tấn công. Xem docs/VMWARE_PROGRESS_FILE_AUDIT.md và docs/FIRST_VMWARE_HOSTONLY_EVIDENCE_SESSION.md.

## Kiểm thử network-free

    py -3.12 -m pytest -q tests/test_vmware_cooperative_stop.py

Các bài kiểm thử dùng mock để xác nhận STOP trước probe, sau Red, sau Zeek và Ctrl+C đều không gây tuyên bố thành công giả.
