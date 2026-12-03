# Phiếu thực nghiệm VMware và bàn giao chứng cứ G6

**Trạng thái hiện tại là PENDING_STUDENT_EVIDENCE.** Mỗi phiên cần một thư mục hồ sơ riêng. Người phụ trách ghi phạm vi được phê duyệt, vai trò, nguồn thời gian, model chính và tiêu chí gắn nhãn trước khi START. Phân công người vận hành xem SOC và hai người đọc chứng cứ độc lập. Nếu người gắn nhãn đã nhìn thấy dự đoán của phiên, ghi nhận việc mất mù và tổ chức phiên đánh giá khác.

## 1. Chuẩn bị trên máy Windows

Chạy PowerShell tại thư mục repository. Các đường dẫn dưới đây dành cho laptop DA005 đã kiểm tra ở V8. Mở hai VM đã xét duyệt, kiểm tra toàn bộ NIC chỉ nối VMnet2 Host-only và forwarding tắt. Nếu gặp STOP marker, giữ marker và xác minh nguyên nhân với người phụ trách.

```powershell
$py = '.\.venv\Scripts\python.exe'
$kit = 'scripts/g6_experiment_toolkit.py'
$private = Read-Host 'Thư mục chứng cứ riêng ngoài Git'
$config = Get-Content -Raw (Join-Path $private 'v8-operator/launch-config.json') | ConvertFrom-Json
$v1 = $config.v1_model
$v2 = $config.v2_model
$sessionRoot = Read-Host 'Thư mục phiên tuyệt đối ngoài Git (SessionsDir của launcher đang dùng hoặc sẽ dùng)'
$launch = @{
  ProfilePath = $config.v1_profile
  ProfileSha256 = $config.v1_profile_sha256
  SessionsDir = $sessionRoot
  ManifestPath = $config.manifest
  ManifestSha256 = $config.manifest_sha256
  PublicCorpusManifest = $true
  ConfirmHostOnly = $true
}
```

Nếu các dịch vụ DA005 đã chạy, đối chiếu `SessionsDir` với cấu hình khởi động của chính backend, kiểm tra Host-only đã duyệt, trạng thái phiên, Sensor healthy và đúng model. Nếu chưa chạy, dùng `& .\scripts\launch_local_demo.ps1 @launch -CheckOnly` khi cả hai cổng trống và kiểm tra exit 0. Trên máy dùng lệnh PowerShell theo từng process, lệnh tương đương ở [runbook mục 1](DA005_DEMO_RUNBOOK.md). Với v2, chọn profile `$config.v2_profile`, pin `$config.v2_profile_sha256` và thêm `$launch.AllowExperimentalV2Model = $true` trước tiền kiểm. Model chạy lúc thu mới có số đo độ trễ live. Hai model sẽ được chấm lại trên cùng dữ liệu sau STOP.

## 2. Khóa thiết kế rồi ghi sự kiện độc lập

1. Chọn trước `$purpose` là `calibration` hoặc `acceptance`. Dùng phiên mới cho mỗi lần chạy. Khóa cấu hình sau calibration. Mỗi phiên nghiệm thu có ID mới, trong đó có ít nhất một `benign_control` và một `authorized_security_experiment`. Ghi mã tham chiếu cho phép thực nghiệm vào sổ riêng.
2. Ghi cặp thời gian gần đồng thời bằng đồng hồ UTC của Windows và guest. Có thể lấy từ Windows bằng `[DateTimeOffset]::UtcNow.ToString('o')`, từ console Ubuntu bằng `date -u --iso-8601=ns`. Lưu cả lệnh và kết quả trong sổ. Dừng nếu chênh quá 2 giây. Điền mã phiên, mã người vận hành, CIDR và hai giá trị đo thực vào các biến sau khi được xác nhận.

```powershell
$sid = Read-Host 'Mã phiên mới'
$operator = Read-Host 'Mã người vận hành'
$kind = Read-Host 'benign_control hoặc authorized_security_experiment'
$purpose = Read-Host 'calibration hoặc acceptance'
$cidr = Read-Host 'CIDR được phê duyệt'
$hostUtc = Read-Host 'UTC Windows đã đo'
$guestUtc = Read-Host 'UTC guest đã đo'
$caseDir = Join-Path $private "v8-operator/evaluation/$sid"
$pre = Join-Path $caseDir 'session_protocol.json'
& $py $kit init-session --session-dir $caseDir --session-id $sid --operator-id $operator `
  --experiment-type $kind --purpose $purpose --authorized-cidr $cidr --host-utc $hostUtc --guest-utc $guestUtc
```

3. Ghi `protocol_sha256` trả về vào sổ độc lập. Kiểm tra `within_clock_tolerance=true`. Nếu dịch vụ chưa chạy, khởi động `& .\scripts\launch_local_demo.ps1 @launch` một lần sau tiền kiểm. Trên giao diện VMware, xác nhận HEALTHY, bấm START và chờ trạng thái đang theo dõi.
4. Người có thẩm quyền trực tiếp điều khiển hoạt động đã duyệt. Người ghi sự kiện dùng đồng hồ riêng, ghi UTC bắt đầu và kết thúc **thực tế** của từng sự kiện, loại hoạt động và tham chiếu chứng cứ. Giữ nguyên bản ghi tại thời điểm quan sát. Sau STOP dùng chứng cứ mạng mù để liên kết UID. Lưu danh sách dưới `events.json` bên ngoài detector. Mỗi phần tử có `event_id`, `category`, `started_at_utc`, `ended_at_utc` và, khi đối chiếu được, `linked_uids` hoặc `linked_correlation_groups`. Phiên không có sự kiện được ghi nhận dùng `[]`. Công cụ giữ latency chưa đo nếu liên kết thiếu hoặc mơ hồ. Không suy ra liên kết từ cảnh báo AI.
5. Sau STOP tải báo cáo SOC vào thư mục người vận hành, ghi monitor session ID từ báo cáo và khóa hash của bản tải xuống. Người gắn nhãn chỉ nhận log mù cùng chứng cứ sự kiện độc lập.

## 3. Niêm phong và gắn nhãn

```powershell
$monitorId = Read-Host 'session_id từ báo cáo STOP'
$journal = Join-Path $sessionRoot "continuous/$monitorId/records.sqlite3"
$prePin = Read-Host 'SHA-256 đã ghi trước START'
$sealed = Join-Path $caseDir 'sealed_protocol.json'
$blind = Join-Path $caseDir 'blinded'
& $py $kit seal-session --journal $journal --protocol $pre --expected-protocol-sha256 $prePin `
  --events-json (Join-Path $caseDir 'events.json') --output $sealed
& $py $kit export-blinded --journal $journal --out-dir $blind
```

Ghi riêng `sealed_protocol_sha256` và `conn_log_sha256`. Phát cho A và B các bản riêng của log và phiếu tương ứng. Hai người chỉ điền 0 hoặc 1 khi có đủ bằng chứng. Để null cho UID chưa thể kết luận và giữ phiên pending. Sau khi khóa, mỗi người gửi riêng hash SHA-256 chữ thường của phiếu, tính bằng `(Get-FileHash -Algorithm SHA256 <file>).Hash.ToLowerInvariant()`. Đặt các phiếu cuối tại thư mục mù.

```powershell
$logPin = Read-Host 'conn_log_sha256 từ export'
$aPin = Read-Host 'SHA-256 phiếu do A cung cấp'
$bPin = Read-Host 'SHA-256 phiếu do B cung cấp'
$common = @('--log', "$blind/conn.log", '--annotation-a', "$blind/annotator_a.json",
  '--annotation-b', "$blind/annotator_b.json", '--expected-log-sha256', $logPin,
  '--expected-a-sha256', $aPin, '--expected-b-sha256', $bPin)
& $py scripts/review_zeek_annotation_agreement.py @common --output "$blind/agreement.json"
& $py scripts/prepare_zeek_disagreements.py @common --output "$blind/worksheet.json" --acknowledge-private-uids
```

Hai người đối chiếu bất đồng trên chứng cứ gốc và ghi nguồn cho từng quyết định trong worksheet. Giữ worksheet kể cả khi có 0 bất đồng. Chỉ người đã rà soát mới thực hiện bước xác nhận thủ công và khóa hash cuối.

```powershell
$wPin = Read-Host 'SHA-256 worksheet đã khóa sau hòa giải'
$worksheet = @('--worksheet', "$blind/worksheet.json", '--expected-worksheet-sha256', $wPin)
& $py scripts/finalize_zeek_adjudication.py @common @worksheet `
  --output "$blind/final_labels.json" --confirm-manual-evidence-review
$finalPin = Read-Host 'SHA-256 nhãn cuối đã khóa'
& $py scripts/verify_zeek_final_labels.py @common @worksheet `
  --final-annotation "$blind/final_labels.json" --expected-final-sha256 $finalPin
```

## 4. Hậu kiểm

```powershell
$sealPin = Read-Host 'sealed_protocol_sha256 đã ghi'
& $py $kit evaluate-session --journal $journal --protocol $sealed --expected-protocol-sha256 $sealPin `
  --final-labels "$blind/final_labels.json" --expected-labels-sha256 $finalPin `
  --review-sha256 $aPin $bPin $wPin --compare-models $v1 $v2 --output-report "$caseDir/assessment.json"
```

Kiểm tra `purpose`, số flow, số sự kiện, số sự kiện liên kết và số TP bị loại khỏi latency. `paired_offline_replay` cho biết kết quả từng model trên cùng UID theo thứ tự ghi sổ. `event_to_first_linked_alert_ms` tính một quan sát cho mỗi sự kiện liên kết, còn `independent_detection_latency_ms` tính theo từng TP liên kết. Mốc cuối là `issued_ns` của cảnh báo có trong journal sau STOP. Timestamp được lấy ngay trước INSERT, chưa đo riêng thời gian commit SQLite hay vẽ lên trình duyệt. Chỉ tổng hợp các phiên acceptance với model, quy tắc và ngưỡng đã khóa. Báo riêng phiên không phát hiện, trường hợp thiếu lớp, sự kiện chưa ghép và khoảng bất định. Lưu hồ sơ thô ngoài Git. Chỉ xuất số liệu tổng hợp sau khi kiểm tra thông tin riêng.
